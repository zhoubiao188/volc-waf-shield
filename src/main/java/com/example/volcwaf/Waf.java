package com.example.volcwaf;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.LongAdder;

/**
 * 一个最小可用的 WAF 反向代理：接住全部请求 → 规则/限速判定 → 放行则转发给业务。
 *
 * 模式由 -Dwaf.mode=off|legacy|fixed 决定，限速由 -Dwaf.rate=N 决定（每秒每 IP 放行数，0 = 不限）。
 * 业务端口 18201，管理端口 18202（必须独立）。
 */
public final class Waf {

    static final String MODE = System.getProperty("waf.mode", "legacy");
    static final int RATE = Integer.getInteger("waf.rate", 200);

    static final LongAdder total = new LongAdder();
    static final LongAdder blockedRule = new LongAdder();
    static final LongAdder blockedRate = new LongAdder();
    static final LongAdder passed = new LongAdder();
    static final LongAdder upstreamErr = new LongAdder();
    static final LongAdder wafNanos = new LongAdder();
    static final AtomicLong wafMaxNanos = new AtomicLong();
    /** WAF 自身耗时直方图，每格 50µs，上限 ~51ms。 */
    static final int[] HIST = new int[1024];

    static final HttpClient CLIENT = HttpClient.newBuilder()
            .version(HttpClient.Version.HTTP_1_1)
            .connectTimeout(Duration.ofSeconds(1))
            .build();

    public static void main(String[] args) throws Exception {
        HttpServer biz = HttpServer.create(new InetSocketAddress("127.0.0.1", 18201), 2048);
        biz.setExecutor(Executors.newVirtualThreadPerTaskExecutor());
        biz.createContext("/", Waf::handle);
        biz.start();

        HttpServer admin = HttpServer.create(new InetSocketAddress("127.0.0.1", 18202), 128);
        admin.setExecutor(Executors.newVirtualThreadPerTaskExecutor());
        admin.createContext("/admin/stats", Waf::stats);
        admin.start();

        System.out.println("[waf] mode=" + MODE + " rate=" + RATE + " business=18201 admin=18202");
    }

    static void handle(HttpExchange ex) throws IOException {
        long t0 = System.nanoTime();
        String uri = ex.getRequestURI().toString();
        String xff = ex.getRequestHeaders().getFirst("X-Forwarded-For");
        String remote = ex.getRemoteAddress().getAddress().getHostAddress();

        Rules.Decision d = Rules.check(uri, xff, remote, RATE, MODE);
        total.increment();

        long cost = System.nanoTime() - t0;
        wafNanos.add(cost);
        wafMaxNanos.accumulateAndGet(cost, Math::max);
        HIST[Math.min((int) (cost / 50_000), HIST.length - 1)]++;

        if (d.blocked()) {
            if ("rate".equals(d.reason())) {
                blockedRate.increment();
                reply(ex, 429, "{\"blocked\":\"rate\"}");
            } else {
                blockedRule.increment();
                reply(ex, 403, "{\"blocked\":\"rule\"}");
            }
            return;
        }

        passed.increment();
        try {
            HttpRequest req = HttpRequest.newBuilder(URI.create("http://127.0.0.1:18200" + uri))
                    .timeout(Duration.ofSeconds(5))
                    .header("X-Real-Client", d.ip())
                    .GET()
                    .build();
            HttpResponse<byte[]> resp = CLIENT.send(req, HttpResponse.BodyHandlers.ofByteArray());
            byte[] body = resp.body();
            ex.getResponseHeaders().add("Content-Type", "application/json");
            ex.sendResponseHeaders(resp.statusCode(), body.length);
            try (OutputStream os = ex.getResponseBody()) {
                os.write(body);
            }
        } catch (Exception e) {
            upstreamErr.increment();
            reply(ex, 502, "{\"blocked\":\"upstream\"}");
        }
    }

    static void reply(HttpExchange ex, int code, String body) throws IOException {
        byte[] b = body.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().add("Content-Type", "application/json");
        ex.sendResponseHeaders(code, b.length);
        try (OutputStream os = ex.getResponseBody()) {
            os.write(b);
        }
        drain(ex);
    }

    static void drain(HttpExchange ex) {
        try (InputStream is = ex.getRequestBody()) {
            is.transferTo(OutputStream.nullOutputStream());
        } catch (IOException ignored) {
        }
    }

    static void stats(HttpExchange ex) throws IOException {
        long n = total.sum();
        long sumUs = wafNanos.sum() / 1000;
        long avgUs = n == 0 ? 0 : sumUs / n;
        long p50 = pct(50, n);
        long p99 = pct(99, n);
        String body = "{\"mode\":\"" + MODE + "\",\"rate\":" + RATE
                + ",\"total\":" + n
                + ",\"passed\":" + passed.sum()
                + ",\"blockedRule\":" + blockedRule.sum()
                + ",\"blockedRate\":" + blockedRate.sum()
                + ",\"upstreamErr\":" + upstreamErr.sum()
                + ",\"wafAvgUs\":" + avgUs
                + ",\"wafP50Us\":" + p50
                + ",\"wafP99Us\":" + p99
                + ",\"wafMaxUs\":" + (wafMaxNanos.get() / 1000)
                + ",\"buckets\":" + Rules.bucketCount() + "}";
        byte[] b = body.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().add("Content-Type", "application/json");
        ex.sendResponseHeaders(200, b.length);
        try (OutputStream os = ex.getResponseBody()) {
            os.write(b);
        }
    }

    static long pct(int p, long n) {
        if (n == 0) {
            return 0;
        }
        long target = (long) Math.ceil(n * p / 100.0);
        long acc = 0;
        for (int i = 0; i < HIST.length; i++) {
            acc += HIST[i];
            if (acc >= target) {
                return i * 50L;
            }
        }
        return HIST.length * 50L;
    }
}
