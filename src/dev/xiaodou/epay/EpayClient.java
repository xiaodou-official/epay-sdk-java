package dev.xiaodou.epay;

import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * 易支付协议（MD5 签名家族）客户端——建单 / 查单 / 通知验签。
 *
 * <p>三个端点（路径名是协议家族约定）：{@code submit.php}（表单跳转收单）、
 * {@code mapi.php}（程序化收单）、{@code api.php}（act=order 查订单）。
 *
 * <p>约束（与服务端一致）：pid 8 位数字；金额元为单位最多两位小数；
 * notify_url / return_url 必须 https；type 仅 {@code alipay}/{@code wxpay}；
 * 出站不含空值；通知回执＝HTTP 2xx 且响应体 {@code success}（大小写不敏感）。
 */
public final class EpayClient {
    /** 支持的支付方式。 */
    public static final String[] SUPPORTED_TYPES = {"alipay", "wxpay"};
    /** 通知确认应答体。 */
    public static final String NOTIFY_ACK = "success";

    private static final Pattern MONEY_PATTERN = Pattern.compile("^\\d+(?:\\.\\d{1,2})?$");
    private static final Pattern PID_PATTERN = Pattern.compile("^[1-9]\\d{7}$");
    private static final Pattern HTTPS_PATTERN = Pattern.compile("^https://");

    private final HttpClient http =
        HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10)).build();

    /** 协议约束异常；{@link #code} 为机器可读原因。 */
    public static class ProtocolException extends RuntimeException {
        /** 机器可读错误码（PID_INVALID / MONEY_INVALID / TYPE_UNSUPPORTED …）。 */
        public final String code;

        ProtocolException(String code, String message) {
            super(message);
            this.code = code;
        }
    }

    /** 建单参数集合（网关基址 + 三值 + 订单字段），字段名即协议字段名。 */
    public record Order(
        String gateway, String pid, String secret, String outTradeNo, String name,
        String money, String type, String notifyUrl, String returnUrl) {
    }

    private void assertCommonOrderFields(Order order) {
        if (order.pid() == null || !PID_PATTERN.matcher(order.pid()).matches()) {
            throw new ProtocolException("PID_INVALID", "pid 必须是 8 位数字（首位非 0）");
        }
        if (order.secret() == null || order.secret().isEmpty()) {
            throw new ProtocolException("SECRET_MISSING", "缺少商户密钥 secret");
        }
        if (order.money() == null || !MONEY_PATTERN.matcher(order.money()).matches()) {
            throw new ProtocolException("MONEY_INVALID", "money 必须是元为单位的正数，最多两位小数（如 1.10）");
        }
        if (order.notifyUrl() == null || !HTTPS_PATTERN.matcher(order.notifyUrl()).find()) {
            throw new ProtocolException("NOTIFY_URL_INVALID", "notify_url 必须 https");
        }
        if (order.returnUrl() != null && !order.returnUrl().isEmpty()
                && !HTTPS_PATTERN.matcher(order.returnUrl()).find()) {
            throw new ProtocolException("RETURN_URL_INVALID", "return_url 必须 https");
        }
        if (order.type() != null && !order.type().isEmpty() && !isSupportedType(order.type())) {
            throw new ProtocolException(
                "TYPE_UNSUPPORTED", "type 仅支持 alipay / wxpay；QQ 钱包不在协议面支持范围内");
        }
    }

    private static boolean isSupportedType(String type) {
        for (String supported : SUPPORTED_TYPES) {
            if (supported.equals(type)) {
                return true;
            }
        }
        return false;
    }

    private static String gatewayBase(String gateway) {
        String base = gateway == null ? "" : gateway.replaceAll("/+$", "");
        if (!HTTPS_PATTERN.matcher(base).find()) {
            throw new ProtocolException("GATEWAY_INVALID", "gateway 必须是 https 网关基址");
        }
        return base;
    }

    /** 构造签名后的建单参数（submit.php / mapi.php 通用；出站不含空值）。 */
    public Map<String, String> buildOrderParams(Order order) {
        assertCommonOrderFields(order);
        Map<String, String> params = new LinkedHashMap<>();
        params.put("pid", order.pid());
        params.put("out_trade_no", order.outTradeNo());
        params.put("name", order.name() == null || order.name().isEmpty() ? order.outTradeNo() : order.name());
        params.put("money", order.money());
        params.put("notify_url", order.notifyUrl());
        params.put("type", order.type() == null ? "" : order.type());
        params.put("sign_type", "MD5");
        params.put("sign", "");
        if (order.returnUrl() != null && !order.returnUrl().isEmpty()) {
            params.put("return_url", order.returnUrl());
        }
        params.put("sign", EpaySign.computeSign(params, order.secret()));
        return params;
    }

    /** submit.php 跳转收单：返回带签名参数的完整 URL（GET 形态）。 */
    public String buildSubmitUrl(Order order) {
        Map<String, String> params = buildOrderParams(order);
        StringBuilder query = new StringBuilder();
        for (Map.Entry<String, String> entry : params.entrySet()) {
            if (entry.getValue().isEmpty()) {
                continue;
            }
            if (query.length() > 0) {
                query.append('&');
            }
            query.append(URLEncoder.encode(entry.getKey(), java.nio.charset.StandardCharsets.UTF_8))
                .append('=')
                .append(URLEncoder.encode(entry.getValue(), java.nio.charset.StandardCharsets.UTF_8));
        }
        return gatewayBase(order.gateway()) + "/submit.php?" + query;
    }

    /** mapi.php 程序化收单，返回网关 JSON 应答文本（字段以网关文档为准）。 */
    public String mapiCreateOrder(Order order) throws Exception {
        Map<String, String> params = buildOrderParams(order);
        StringBuilder body = new StringBuilder();
        for (Map.Entry<String, String> entry : params.entrySet()) {
            if (entry.getValue().isEmpty()) {
                continue;
            }
            if (body.length() > 0) {
                body.append('&');
            }
            body.append(URLEncoder.encode(entry.getKey(), java.nio.charset.StandardCharsets.UTF_8))
                .append('=')
                .append(URLEncoder.encode(entry.getValue(), java.nio.charset.StandardCharsets.UTF_8));
        }
        HttpRequest request = HttpRequest.newBuilder()
            .uri(URI.create(gatewayBase(order.gateway()) + "/mapi.php"))
            .header("Content-Type", "application/x-www-form-urlencoded")
            .POST(HttpRequest.BodyPublishers.ofString(body.toString()))
            .build();
        HttpResponse<String> response = http.send(request, HttpResponse.BodyHandlers.ofString());
        if (response.statusCode() != 200) {
            throw new ProtocolException("GATEWAY_HTTP_ERROR", "mapi.php HTTP " + response.statusCode());
        }
        return response.body();
    }

    /** api.php 查订单（act=order），返回网关 JSON 应答文本。 */
    public String queryOrder(String gateway, String pid, String secret, String outTradeNo) throws Exception {
        String base = gatewayBase(gateway);
        Map<String, String> params = new LinkedHashMap<>();
        params.put("act", "order");
        params.put("pid", pid);
        params.put("out_trade_no", outTradeNo);
        params.put("sign_type", "MD5");
        params.put("sign", "");
        params.put("sign", EpaySign.computeSign(params, secret));
        StringBuilder body = new StringBuilder();
        for (Map.Entry<String, String> entry : params.entrySet()) {
            if (body.length() > 0) {
                body.append('&');
            }
            body.append(URLEncoder.encode(entry.getKey(), java.nio.charset.StandardCharsets.UTF_8))
                .append('=')
                .append(URLEncoder.encode(entry.getValue(), java.nio.charset.StandardCharsets.UTF_8));
        }
        HttpRequest request = HttpRequest.newBuilder()
            .uri(URI.create(base + "/api.php"))
            .header("Content-Type", "application/x-www-form-urlencoded")
            .POST(HttpRequest.BodyPublishers.ofString(body.toString()))
            .build();
        HttpResponse<String> response = http.send(request, HttpResponse.BodyHandlers.ofString());
        if (response.statusCode() != 200) {
            throw new ProtocolException("GATEWAY_HTTP_ERROR", "api.php HTTP " + response.statusCode());
        }
        return response.body();
    }

    /**
     * 验证异步通知。验签通过 ≠ 支付成功——{@code paid} 以 {@code trade_status}
     * 判断；拿到 {@code trade_no} 后建议主动查单核对再发货。
     */
    public EpaySign.VerifyResult verifyNotify(Map<String, String> params, String secret) {
        EpaySign.VerifyResult sign = EpaySign.verifySign(params, secret);
        if (!sign.ok()) {
            return sign;
        }
        return EpaySign.VerifyResult.pass(); // paid 与否由调用方按 trade_status 判断（见 README）
    }
}
