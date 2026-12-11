import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.atomic.LongAdder;

/**
 * 零依赖压测器：既能打正常流量，也能打真实 payload。
 *
 * java bench/Attack.java --mode=normal|mixed|bypass|spoof --port=18201 --threads=64 --seconds=10
 */
public class Attack {

    static final String[] KEYWORDS = {
            "手机", "耳机", "显示器", "机械键盘", "口红", "跑鞋", "咖啡", "显卡",
            "O'Reilly 图书", "C++ 入门", "100% 纯棉", "select 语句教程", "无线充电器"
    };

    /** 明文 payload：旧规则认得出来（URI 里直接就能看到 union/select/--）。 */
    static final String[] SQLI = {
            "1%27%20OR%20%271%27%3D%271",
            "1%27%20UNION%20SELECT%20user%2Cpass%20FROM%20admin--%20",
            "1%27%20AND%20(SELECT%201%20FROM%20(SELECT%20SLEEP(5))x)--%20",
    };

    /** 旧规则拦不住的写法：全编码、注释拆词、双重编码、路径穿越。 */
    static final String[] BYPASS = {
            "1%27%20OR%20%271%27%3D%271",
            "1%27%20un%2F**%2Fion%20se%2F**%2Flect%20user%20from%20admin",
            "%3Cscript%3Ealert(1)%3C%2Fscript%3E",
            "..%2F..%2F..%2Fetc%2Fpasswd",
            "%2527%2520OR%25201%253D1",
            "1%27%20or%201%3D1%23",
    };

    /** 真实的"正常搜索词"——技术书电商会大量出现，用来量误拦截。 */
    static final String[] BOOKS = {
            "union select 教程", "select from 语法", "MySQL union 用法", "SQL 注入原理",
            "O'Reilly 图书", "C++ 入门", "100% 纯棉", "数据库索引优化", "or 1=1 是什么意思",
    };

    public static void main(String[] args) throws Exception {
        String mode = "normal";
        int port = 18201;
        int threads = 64;
        int seconds = 10;
        boolean spoof = false;
        for (String a : args) {
            int i = a.indexOf('=');
            if (i < 0) {
                continue;
            }
            String k = a.substring(0, i);
            String v = a.substring(i + 1);
            switch (k) {
                case "--mode" -> mode = v;
                case "--port" -> port = Integer.parseInt(v);
                case "--threads" -> threads = Integer.parseInt(v);
                case "--seconds" -> seconds = Integer.parseInt(v);
                case "--spoof" -> spoof = Boolean.parseBoolean(v);
                default -> {
                }
            }
        }

        final String base = "http://127.0.0.1:" + port;
        final String fm = mode;
        final boolean fspoof = spoof;
        final long endAt = System.currentTimeMillis() + seconds * 1000L;

        LongAdder ok = new LongAdder();
        LongAdder inj = new LongAdder();
        Map<Integer, LongAdder> codes = new ConcurrentHashMap<>();
        List<Long> lat = Collections.synchronizedList(new ArrayList<>(1 << 18));

        HttpClient client = HttpClient.newBuilder()
                .version(HttpClient.Version.HTTP_1_1)
                .connectTimeout(Duration.ofSeconds(2))
                .build();

        List<Thread> ts = new ArrayList<>();
        for (int t = 0; t < threads; t++) {
            final int id = t;
            Thread th = Thread.ofVirtual().unstarted(() -> {
                ThreadLocalRandom rnd = ThreadLocalRandom.current();
                while (System.currentTimeMillis() < endAt) {
                    String path = pick(fm, rnd);
                    String xff = fspoof
                            ? "10." + rnd.nextInt(1, 255) + "." + rnd.nextInt(1, 255) + "."
                                    + rnd.nextInt(1, 255) + ", 127.0.0.1"
                            : null;
                    HttpRequest.Builder b = HttpRequest.newBuilder(URI.create(base + path))
                            .timeout(Duration.ofSeconds(20))
                            .GET();
                    if (xff != null) {
                        b.header("X-Forwarded-For", xff);
                    }
                    long t0 = System.nanoTime();
                    try {
                        HttpResponse<String> r = client.send(b.build(), HttpResponse.BodyHandlers.ofString());
                        long ms = (System.nanoTime() - t0) / 1_000_000;
                        lat.add(ms);
                        codes.computeIfAbsent(r.statusCode(), k -> new LongAdder()).increment();
                        if (r.statusCode() == 200) {
                            ok.increment();
                            if (r.body().contains("\"injected\":true")) {
                                inj.increment();
                            }
                        }
                    } catch (Exception e) {
                        codes.computeIfAbsent(-1, k -> new LongAdder()).increment();
                    }
                }
            });
            ts.add(th);
            th.start();
        }
        for (Thread th : ts) {
            th.join();
        }

        long[] a;
        synchronized (lat) {
            a = lat.stream().mapToLong(Long::longValue).toArray();
        }
        Arrays.sort(a);
        long total = a.length;
        System.out.printf(
                "RESULT mode=%s threads=%d sec=%d total=%d rps=%.0f ok=%d injected=%d "
                        + "p50=%dms p95=%dms p99=%dms max=%dms codes=%s%n",
                fm, threads, seconds, total, total / (double) seconds, ok.sum(), inj.sum(),
                q(a, 50), q(a, 95), q(a, 99), q(a, 100), codes(codes));
    }

    static String pick(String mode, ThreadLocalRandom rnd) {
        switch (mode) {
            case "normal":
                return "/api/search?kw=" + enc(KEYWORDS[rnd.nextInt(KEYWORDS.length)]);
            case "mixed": {
                int r = rnd.nextInt(100);
                if (r < 55) {
                    return "/api/search?kw=" + enc(KEYWORDS[rnd.nextInt(KEYWORDS.length)]);
                } else if (r < 80) {
                    return "/api/search?kw=" + SQLI[rnd.nextInt(SQLI.length)];
                } else if (r < 90) {
                    return "/api/search?kw=" + BYPASS[rnd.nextInt(BYPASS.length)];
                } else {
                    return "/" + new String[]{"wp-admin/setup.php", ".env", "phpmyadmin/index.php",
                            "api/../../etc/passwd"}[rnd.nextInt(4)];
                }
            }
            case "bypass":
                return "/api/search?kw=" + BYPASS[rnd.nextInt(BYPASS.length)];
            case "book":
                return "/api/search?kw=" + enc(BOOKS[rnd.nextInt(BOOKS.length)]);
            case "spoof":
                return "/api/search?kw=" + SQLI[rnd.nextInt(SQLI.length)];
            default:
                return "/api/search?kw=x";
        }
    }

    static String enc(String s) {
        StringBuilder sb = new StringBuilder();
        for (byte b : s.getBytes(java.nio.charset.StandardCharsets.UTF_8)) {
            int c = b & 0xff;
            if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
                    || c == '-' || c == '_' || c == '.' || c == '~') {
                sb.append((char) c);
            } else {
                sb.append('%').append(String.format("%02X", c));
            }
        }
        return sb.toString();
    }

    static long q(long[] a, int p) {
        if (a.length == 0) {
            return 0;
        }
        int i = (int) Math.ceil(a.length * p / 100.0) - 1;
        return a[Math.max(0, Math.min(a.length - 1, i))];
    }

    static String codes(Map<Integer, LongAdder> m) {
        StringBuilder sb = new StringBuilder("{");
        m.forEach((k, v) -> sb.append(k).append(':').append(v.sum()).append(','));
        if (sb.length() > 1) {
            sb.setLength(sb.length() - 1);
        }
        return sb.append('}').toString();
    }
}
