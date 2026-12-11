package com.example.volcwaf;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Pattern;

/**
 * 两套规则实现：
 *   LEGACY —— 线上第一版：URI 原样匹配、每条规则 String.matches()（每次重新编译）、先跑规则再限速、IP 取 XFF 首段。
 *   FIXED  —— 修完的样子：先规范化（多次解码 + 去注释 + 折空白 + 小写）、危险字符预筛、预编译短路、限速前置、IP 取 XFF 末段。
 */
final class Rules {

    record Decision(boolean blocked, String reason, String ip) {
        static Decision pass(String ip) {
            return new Decision(false, "", ip);
        }
    }

    /** 线上第一版规则（顺序即优先级）。注意这些字符串每次匹配都要重新 compile。 */
    static final List<String> LEGACY = List.of(
            "(?i).*\\bunion\\b.*\\bselect\\b.*",
            "(?i).*\\bselect\\b.*\\bfrom\\b.*",
            "(?i).*\\bor\\b\\s+\\d+\\s*=\\s*\\d+.*",
            "(?i).*\\bdrop\\b\\s+\\btable\\b.*",
            "(?i).*--.*",
            "(?i).*<script.*",
            "(?i).*\\.\\./.*",
            "(?i).*\\betc/passwd.*"
    );

    /** 修完之后的规则集：只拦"真的能改变 SQL 语义"的形态，而不是见到 union/select 就拦。 */
    static final List<Pattern> FIXED = List.of(
            // 1. 引号 + 逻辑运算符/注释/分号：典型逃出字符串字面量的形态
            Pattern.compile("(?i)['\"]\\s*(\\)|;)?\\s*(or|and|union|select|;|--|#|\\|\\|)"),
            // 2. 关键字在前、引号在后（select ... ' 这种）
            Pattern.compile("(?i)\\b(union|select|insert|update|delete)\\b[\\s\\S]{0,60}['\"]"),
            // 3. 恒等式
            Pattern.compile("(?i)\\b(or|and)\\b\\s*'?\\d+'?\\s*=\\s*'?\\d+"),
            // 4. SQL 注释符
            Pattern.compile("(?i)(--|#)\\s*(\\w|$)"),
            // 5. 时间/报错盲注函数
            Pattern.compile("(?i)\\b(sleep|benchmark|extractvalue|updatexml|load_file)\\s*\\("),
            // 6. XSS
            Pattern.compile("(?i)<script|javascript:|onerror\\s*=|onload\\s*="),
            // 7. 路径穿越 / 敏感文件 / 扫描器
            Pattern.compile("(?i)\\.\\./|/etc/passwd|\\.env\\b|wp-admin|phpmyadmin|\\.git/"),
            // 8. 完整的 union ... select ... from 语句
            Pattern.compile("(?i)\\bunion\\b[\\s\\S]{0,30}\\bselect\\b[\\s\\S]{0,80}\\bfrom\\b")
    );

    /**
     * 再收一版：把"裸恒等式"规则摘掉。因为在本接口里 kw 只会被拼进 '...%kw%...'，
     * 没有引号/注释符的 or 1=1 根本逃不出字面量 —— 那条规则只贡献误报。
     */
    static final List<Pattern> TUNED = List.of(
            Pattern.compile("(?i)['\"]\\s*(\\)|;)?\\s*(or|and|union|select|;|--|#|\\|\\|)"),
            Pattern.compile("(?i)\\b(union|select|insert|update|delete)\\b[\\s\\S]{0,60}['\"]"),
            Pattern.compile("(?i)(--|#)\\s*(\\w|$)"),
            Pattern.compile("(?i)\\b(sleep|benchmark|extractvalue|updatexml|load_file)\\s*\\("),
            Pattern.compile("(?i)<script|javascript:|onerror\\s*=|onload\\s*="),
            Pattern.compile("(?i)\\.\\./|/etc/passwd|\\.env\\b|wp-admin|phpmyadmin|\\.git/"),
            Pattern.compile("(?i)\\bunion\\b[\\s\\S]{0,30}\\bselect\\b[\\s\\S]{0,80}\\bfrom\\b")
    );

    private static final char[] DANGER = {'\'', '"', '<', '>', ';', '(', ')', '-', '#', '%', '/', '\\', '='};

    static Decision check(String uri, String xff, String remoteIp, int rate, String mode) {
        if ("off".equals(mode)) {
            return Decision.pass(remoteIp);
        }
        return switch (mode) {
            case "legacy" -> legacy(uri, xff, remoteIp, rate);
            case "fixed" -> fixed(uri, xff, remoteIp, rate, FIXED);
            case "tuned" -> fixed(uri, xff, remoteIp, rate, TUNED);
            default -> Decision.pass(remoteIp);
        };
    }

    // ------------------------------------------------------------------ legacy

    private static Decision legacy(String uri, String xff, String remoteIp, int rate) {
        String ip = xff == null || xff.isBlank() ? remoteIp : xff.split(",")[0].trim();
        // 规则在前：每个请求都要跑满 8 条正则
        for (String p : LEGACY) {
            if (uri.matches(p)) {                       // 每调用一次就 compile 一次
                return new Decision(true, "rule", ip);
            }
        }
        if (!allow(ip, rate)) {
            return new Decision(true, "rate", ip);
        }
        return new Decision(false, "", ip);
    }

    // ------------------------------------------------------------------- fixed

    private static Decision fixed(String uri, String xff, String remoteIp, int rate, List<Pattern> rules) {
        String ip = clientIp(xff, remoteIp);
        // 1. 限速前置：它只要一次哈希，不该排在 8 条正则后面
        if (rate > 0 && !allow(ip, rate)) {
            return new Decision(true, "rate", ip);
        }
        // 2. 规范化：解码两次（挡 %2527）、去 SQL 注释、折空白、转小写
        String s = normalize(uri);
        // 3. 危险字符预筛：中文关键词这类正常流量一次线性扫描就放过去了
        if (!hasDanger(s)) {
            return Decision.pass(ip);
        }
        for (Pattern p : rules) {
            if (p.matcher(s).find()) {
                return new Decision(true, "rule", ip);
            }
        }
        return Decision.pass(ip);
    }

    /** XFF 链取最右一段：那是上一跳代理（CLB）追加的真实客户端地址，左侧随便客户端怎么写。 */
    private static String clientIp(String xff, String remoteIp) {
        if (xff == null || xff.isBlank()) {
            return remoteIp;
        }
        String[] parts = xff.split(",");
        String last = parts[parts.length - 1].trim();
        return last.isEmpty() ? remoteIp : last;
    }

    static String normalize(String uri) {
        String s = uri;
        for (int i = 0; i < 2; i++) {
            try {
                String d = URLDecoder.decode(s, StandardCharsets.UTF_8);
                if (d.equals(s)) {
                    break;
                }
                s = d;
            } catch (IllegalArgumentException ignored) {
                break;
            }
        }
        // 注释拆词还原：un/**/ion -> union（注意是删掉，不是换成空格）
        s = s.replaceAll("/\\*!?[\\s\\S]{0,30}?\\*/", "");
        s = s.replaceAll("\\s+", " ");
        return s.toLowerCase();
    }

    private static boolean hasDanger(String s) {
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            for (char d : DANGER) {
                if (c == d) {
                    return true;
                }
            }
        }
        return false;
    }

    // -------------------------------------------------------------- rate limit

    private static final ConcurrentHashMap<String, double[]> BUCKETS = new ConcurrentHashMap<>();

    static boolean allow(String ip, int rate) {
        if (rate <= 0) {
            return true;
        }
        if (BUCKETS.size() > 50_000) {
            BUCKETS.clear();
        }
        long now = System.nanoTime();
        double[] b = BUCKETS.computeIfAbsent(ip, k -> new double[]{rate, now});
        synchronized (b) {
            double elapsed = (now - b[1]) / 1e9;
            b[1] = now;
            b[0] = Math.min(rate, b[0] + elapsed * rate);
            if (b[0] >= 1.0) {
                b[0] -= 1.0;
                return true;
            }
            return false;
        }
    }

    static int bucketCount() {
        return BUCKETS.size();
    }
}
