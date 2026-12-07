import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.sun.net.httpserver.HttpServer;
import java.awt.Desktop;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.stream.Collectors;

final class LoginGoogle {
    public static void main(String[] args) throws Exception {
        autenticar(aleatorio());
        System.out.println("Login Google concluído. O cliente recebeu um ID Token.");
    }

    static String autenticar(String nonce) throws Exception {
        String clientId = System.getenv("GOOGLE_OAUTH_CLIENT_ID");
        if (clientId == null || clientId.isBlank())
            throw new IllegalArgumentException("Defina GOOGLE_OAUTH_CLIENT_ID.");
        String verifier = aleatorio();
        String state = aleatorio();
        String challenge = Base64.getUrlEncoder().withoutPadding()
                .encodeToString(Criptografia.sha256(verifier.getBytes(StandardCharsets.US_ASCII)));
        CompletableFuture<String> codigo = new CompletableFuture<>();
        HttpServer callback = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        String redirect = "http://127.0.0.1:" + callback.getAddress().getPort() + "/callback";
        callback.createContext("/callback", req -> {
            try (req) {
                Map<String, String> query = new HashMap<>();
                String raw = req.getRequestURI().getRawQuery();
                if ("GET".equals(req.getRequestMethod())
                        && "/callback".equals(req.getRequestURI().getPath()) && raw != null) {
                    for (String campo : raw.split("&")) {
                        String[] par = campo.split("=", 2);
                        if (par.length == 2)
                            query.put(URLDecoder.decode(par[0], StandardCharsets.UTF_8),
                                    URLDecoder.decode(par[1], StandardCharsets.UTF_8));
                    }
                }
                boolean valido = state.equals(query.get("state"));
                String recebido = query.get("code");
                boolean aceito = valido && recebido != null && !recebido.isBlank()
                        && !query.containsKey("error");
                byte[] resposta = (aceito ? "Resposta recebida. Volte ao terminal."
                        : "Autorizacao recusada ou resposta invalida.").getBytes(StandardCharsets.UTF_8);
                try {
                    req.getResponseHeaders().set("Content-Type", "text/plain; charset=UTF-8");
                    req.getResponseHeaders().set("Cache-Control", "no-store");
                    req.sendResponseHeaders(aceito ? 200 : 400, resposta.length);
                    req.getResponseBody().write(resposta);
                } finally {
                    if (aceito) codigo.complete(recebido);
                    else if (valido) codigo.completeExceptionally(new IOException("Login Google recusado."));
                }
            }
        });

        String code;
        callback.start();
        try {
            URI autorizacao = URI.create("https://accounts.google.com/o/oauth2/v2/auth?" + form(Map.of(
                    "client_id", clientId, "redirect_uri", redirect, "response_type", "code",
                    "scope", "openid email profile", "state", state, "nonce", nonce,
                    "code_challenge", challenge, "code_challenge_method", "S256")));
            System.out.println("Conclua o login Google no navegador.");
            if (Desktop.isDesktopSupported() && Desktop.getDesktop().isSupported(Desktop.Action.BROWSE))
                Desktop.getDesktop().browse(autorizacao);
            else
                System.out.println(autorizacao);
            code = codigo.get(3, TimeUnit.MINUTES);
        } finally {
            callback.stop(0);
        }

        Map<String, String> parametros = new HashMap<>(Map.of(
                "grant_type", "authorization_code", "client_id", clientId, "redirect_uri", redirect,
                "code", code, "code_verifier", verifier));
        String segredo = System.getenv("GOOGLE_OAUTH_CLIENT_SECRET");
        if (segredo != null && !segredo.isBlank()) parametros.put("client_secret", segredo);
        HttpRequest troca = HttpRequest.newBuilder(URI.create("https://oauth2.googleapis.com/token"))
                .timeout(Duration.ofSeconds(15)).header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString(form(parametros))).build();
        try (HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10)).build()) {
            HttpResponse<String> resposta = http.send(troca, HttpResponse.BodyHandlers.ofString());
            if (resposta.statusCode() != 200)
                throw new IOException("O Google recusou a troca do código (HTTP " + resposta.statusCode() + ").");
            JsonObject dados = JsonParser.parseString(resposta.body()).getAsJsonObject();
            if (!dados.has("id_token") || dados.get("id_token").isJsonNull()
                    || dados.get("id_token").getAsString().isBlank())
                throw new IOException("O Google não retornou um ID Token.");
            return dados.get("id_token").getAsString();
        }
    }

    static String aleatorio() {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(Criptografia.aleatorios(32));
    }

    private static String form(Map<String, String> campos) {
        return campos.entrySet().stream().map(campo ->
                URLEncoder.encode(campo.getKey(), StandardCharsets.UTF_8) + "="
                        + URLEncoder.encode(campo.getValue(), StandardCharsets.UTF_8))
                .collect(Collectors.joining("&"));
    }
}
