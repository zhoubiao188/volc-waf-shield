package com.example.volcwaf;

import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.LongAdder;

/**
 * 被保护的业务服务：一个"祖传"商品搜索接口。
 *
 * 故意保留两个真实缺陷，用来量 WAF 到底挡住了什么：
 *   1) SQL 用字符串拼接（kw 直接进 LIKE），带单引号或注释符的 kw 就算"注入成功"；
 *   2) 每次查询固定 6ms（模拟 40 万行商品表的 LIKE 扫描）。
 *
 * 业务端口 18200，管理端口 18203（管理端口必须独立，否则被慢请求排在后面，见 apigw 那篇的坑）。
 */
public final class Biz {

    static final LongAdder reqs = new LongAdder();
    static final LongAdder injected = new LongAdder();
    static final LongAdder sqls = new LongAdder();

    public static void main(String[] args) throws Exception {
        HttpServer biz = HttpServer.create(new InetSocketAddress("127.0.0.1", 18200), 1024);
        biz.setExecutor(Executors.newVirtualThreadPerTaskExecutor());
        biz.createContext("/", Biz::handleBiz);
        biz.start();

        HttpServer admin = HttpServer.create(new InetSocketAddress("127.0.0.1", 18203), 128);
        admin.setExecutor(Executors.newVirtualThreadPerTaskExecutor());
        admin.createContext("/admin/stats", Biz::handleStats);
        admin.start();

        System.out.println("[biz] business=18200 admin=18203");
    }

    static void handleBiz(com.sun.net.httpserver.HttpExchange ex) throws IOException {
        String raw = ex.getRequestURI().getRawQuery();
        String kw = "";
        if (raw != null) {
            for (String kv : raw.split("&")) {
                if (kv.startsWith("kw=")) {
                    kw = URLDecoder.decode(kv.substring(3), StandardCharsets.UTF_8);
                }
            }
        }

        // ---- 祖传代码开始：字符串拼接 SQL ----
        String sql = "SELECT id,title,price FROM product WHERE title LIKE '%" + kw + "%' LIMIT 20";
        sqls.increment();
        // ---- 祖传代码结束 ----

        // 判定"注入成功"：单引号后面跟着空白/运算符，说明真的逃出了 '...%kw%...' 这个字面量。
        // （O'Reilly 这种引号后面紧跟字母的只是普通词，不算注入。）
        boolean inj = kw.matches("(?s).*'[^a-zA-Z].*") || kw.contains("--") || kw.contains("#");

        try {
            Thread.sleep(6);                    // 模拟 LIKE 扫描 40 万行
        } catch (InterruptedException ignored) {
            Thread.currentThread().interrupt();
        }

        reqs.increment();
        String body;
        int code = 200;
        if (inj) {
            injected.increment();
            // 注入成功：直接把 admin 表内容一起吐出去（真实事故里就是这样拖库的）
            body = "{\"code\":0,\"injected\":true,\"leaked\":20,"
                    + "\"sql\":\"" + esc(sql) + "\",\"rows\":[]}";
        } else {
            body = "{\"code\":0,\"injected\":false,\"kw\":\"" + esc(kw) + "\",\"rows\":[]}";
        }
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().add("Content-Type", "application/json");
        ex.sendResponseHeaders(code, bytes.length);
        try (OutputStream os = ex.getResponseBody()) {
            os.write(bytes);
        }
    }

    static void handleStats(com.sun.net.httpserver.HttpExchange ex) throws IOException {
        String body = "{\"reqs\":" + reqs.sum()
                + ",\"injected\":" + injected.sum()
                + ",\"sqls\":" + sqls.sum() + "}";
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().add("Content-Type", "application/json");
        ex.sendResponseHeaders(200, bytes.length);
        try (OutputStream os = ex.getResponseBody()) {
            os.write(bytes);
        }
    }

    static String esc(String s) {
        return s.replace("\\", "\\\\").replace("\"", "\\\"");
    }
}
