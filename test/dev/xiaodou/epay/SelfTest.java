package dev.xiaodou.epay;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 金标向量自检（附录 A；不需要任何密钥）。
 *
 * <p>运行：{@code ./run-self-test.sh}（javac + java，输出 8 组断言结果，失败非零退出）。
 */
public final class SelfTest {
    private static int failures = 0;

    private SelfTest() {}

    private static void check(String name, Object actual, Object expected) {
        boolean pass = java.util.Objects.equals(actual, expected);
        System.out.println((pass ? "✔" : "✘") + " " + name);
        if (!pass) {
            failures++;
            System.out.println("    expected: " + expected);
            System.out.println("    actual:   " + actual);
        }
    }

    /** 简易入口。 */
    public static void main(String[] args) throws Exception {
        final String key = "0123456789abcdef0123456789abcdef";
        final String pid = "10001234";

        // A-1 建单（V1 标准，type=alipay）
        Map<String, String> buildV1 = new LinkedHashMap<>();
        buildV1.put("money", "1.10");
        buildV1.put("name", "VIP会员");
        buildV1.put("notify_url", "https://shop.example.com/notify");
        buildV1.put("out_trade_no", "T202610130001");
        buildV1.put("pid", pid);
        buildV1.put("return_url", "https://shop.example.com/return");
        buildV1.put("type", "alipay");
        final String v1SignString =
            "money=1.10&name=VIP会员&notify_url=https://shop.example.com/notify&out_trade_no=T202610130001"
            + "&pid=10001234&return_url=https://shop.example.com/return&type=alipay";
        final String v1Sign = "7c0825574d041c39e7910b7fc91ab8e0";

        // A-2 出站通知（标准形态）
        Map<String, String> notifyV1 = new LinkedHashMap<>();
        notifyV1.put("money", "1.10");
        notifyV1.put("name", "VIP会员");
        notifyV1.put("out_trade_no", "T202610130001");
        notifyV1.put("pid", pid);
        notifyV1.put("trade_no", "op_9f2k7qw3zp5m8t1y4b6n0r2d4h");
        notifyV1.put("trade_status", "TRADE_SUCCESS");
        notifyV1.put("type", "alipay");
        final String notifySign = "846f28e3b628efa5126a7a75fe30587f";

        // A-3 建单（面板式：无 type、sign_type 不入签名、money 浮点写法）
        Map<String, String> buildPanel = new LinkedHashMap<>();
        buildPanel.put("money", "1.1");
        buildPanel.put("name", "T202610130002");
        buildPanel.put("notify_url", "https://shop.example.com/notify");
        buildPanel.put("out_trade_no", "T202610130002");
        buildPanel.put("pid", pid);
        buildPanel.put("return_url", "https://shop.example.com/return");
        final String panelSignString =
            "money=1.1&name=T202610130002&notify_url=https://shop.example.com/notify&out_trade_no=T202610130002"
            + "&pid=10001234&return_url=https://shop.example.com/return";
        final String panelSign = "47e459706498516d14494b08c7d44c22";

        check("A-1 签名串", EpaySign.buildCanonicalSignString(buildV1), v1SignString);
        check("A-1 签名", EpaySign.computeSign(buildV1, key), v1Sign);
        check("A-2 签名串", EpaySign.buildCanonicalSignString(notifyV1),
            "money=1.10&name=VIP会员&out_trade_no=T202610130001&pid=10001234"
            + "&trade_no=op_9f2k7qw3zp5m8t1y4b6n0r2d4h&trade_status=TRADE_SUCCESS&type=alipay");
        check("A-2 签名", EpaySign.computeSign(notifyV1, key), notifySign);
        check("A-2 验签", EpaySign.verifySign(withSign(notifyV1, notifySign), key).ok(), true);
        check("A-3 签名串", EpaySign.buildCanonicalSignString(buildPanel), panelSignString);
        check("A-3 签名", EpaySign.computeSign(buildPanel, key), panelSign);

        // 验签容错：大写 hex 容忍 / 篡改必败
        check("A-2 大写 hex 验签", EpaySign.verifySign(withSign(notifyV1, notifySign.toUpperCase()), key).ok(), true);
        Map<String, String> tampered = new LinkedHashMap<>(notifyV1);
        tampered.put("money", "99.99");
        tampered.put("sign", notifySign);
        check("篡改必败", EpaySign.verifySign(tampered, key).reason(), "SIGN_MISMATCH");

        // buildOrderParams 与向量互证（sign_type 不入签名串；空值 type 不出站参与）
        EpayClient client = new EpayClient();
        Map<String, String> params = client.buildOrderParams(new EpayClient.Order(
            "https://pay.example.com", pid, key, "T202610130001", "VIP会员",
            "1.10", "alipay", "https://shop.example.com/notify", "https://shop.example.com/return"));
        check("buildOrderParams 签名＝A-1", params.get("sign"), v1Sign);
        check("buildOrderParams sign_type", params.get("sign_type"), "MD5");
        check("submitUrl 前缀", client.buildSubmitUrl(new EpayClient.Order(
            "https://pay.example.com/", pid, key, "T202610130001", "VIP会员",
            "1.10", "alipay", "https://shop.example.com/notify", null)).startsWith(
            "https://pay.example.com/submit.php?"), true);
        check("notifyAck", EpayClient.NOTIFY_ACK, "success");

        // fail-closed：qqpay / 非 https / 金额三位小数 / pid 首位 0
        check("qqpay 拒绝", expectCode(() -> client.buildOrderParams(new EpayClient.Order(
            "https://pay.example.com", pid, key, "T1", "x", "1.00", "qqpay",
            "https://s.example.com/n", null))), "TYPE_UNSUPPORTED");
        check("http 通知地址拒绝", expectCode(() -> client.buildOrderParams(new EpayClient.Order(
            "https://pay.example.com", pid, key, "T1", "x", "1.00", null,
            "http://s.example.com/n", null))), "NOTIFY_URL_INVALID");
        check("三位小数拒绝", expectCode(() -> client.buildOrderParams(new EpayClient.Order(
            "https://pay.example.com", pid, key, "T1", "x", "1.000", null,
            "https://s.example.com/n", null))), "MONEY_INVALID");
        check("pid 首位 0 拒绝", expectCode(() -> client.buildOrderParams(new EpayClient.Order(
            "https://pay.example.com", "01234567", key, "T1", "x", "1.00", null,
            "https://s.example.com/n", null))), "PID_INVALID");

        System.out.println(failures == 0 ? "ALL PASS" : failures + " FAILURES");
        if (failures > 0) {
            System.exit(1);
        }
    }

    private static Map<String, String> withSign(Map<String, String> params, String sign) {
        Map<String, String> copy = new LinkedHashMap<>(params);
        copy.put("sign", sign);
        return copy;
    }

    private static String expectCode(Runnable action) {
        try {
            action.run();
            return "NO_THROW";
        } catch (EpayClient.ProtocolException e) {
            return e.code;
        }
    }
}
