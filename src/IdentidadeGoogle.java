import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import java.io.IOException;
import java.math.BigInteger;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.RSAPublicKeySpec;
import java.time.Duration;
import java.time.Instant;
import java.time.Clock;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;

record IdentidadeGoogle(String sub, String email) {
    static final class Validador {
        @FunctionalInterface
        interface FonteJwks {
            String obter() throws IOException, InterruptedException, GeneralSecurityException;
        }

        private static final Base64.Decoder BASE64 = Base64.getUrlDecoder();
        private final String clientId;
        private final Clock relogio;
        private final FonteJwks fonte;
        private Map<String, PublicKey> chaves = Map.of();
        private Instant atualizarDepois = Instant.EPOCH;

        Validador(String clientId) {
            this(clientId, Clock.systemUTC(), Validador::buscarJwks);
        }

        // Permite testar JWTs assinados com chaves fictícias sem chamar o Google.
        Validador(String clientId, Clock relogio, FonteJwks fonte) {
            if (clientId == null || clientId.isBlank())
                throw new IllegalArgumentException("Defina GOOGLE_OAUTH_CLIENT_ID no servidor.");
            this.clientId = clientId;
            this.relogio = relogio;
            this.fonte = fonte;
        }

        IdentidadeGoogle validar(String token, String nonce) throws GeneralSecurityException {
            try {
                String[] partes = token.split("\\.", -1);
                if (partes.length != 3) throw rejeitar();
                JsonObject header = lerParte(partes[0]);
                if (!"RS256".equals(texto(header, "alg")) || header.has("crit")) throw rejeitar();
                Signature assinatura = Signature.getInstance("SHA256withRSA");
                assinatura.initVerify(chave(texto(header, "kid")));
                assinatura.update((partes[0] + "." + partes[1]).getBytes(StandardCharsets.US_ASCII));
                if (!assinatura.verify(BASE64.decode(partes[2]))) throw rejeitar();

                JsonObject dados = lerParte(partes[1]);
                String emissor = texto(dados, "iss");
                long agora = relogio.instant().getEpochSecond();
                long emitido = dados.getAsJsonPrimitive("iat").getAsBigDecimal().longValueExact();
                long expira = dados.getAsJsonPrimitive("exp").getAsBigDecimal().longValueExact();
                var emailVerificado = dados.getAsJsonPrimitive("email_verified");
                if ((!emissor.equals("accounts.google.com") && !emissor.equals("https://accounts.google.com"))
                        || !clientId.equals(texto(dados, "aud"))
                        || (dados.has("azp") && !clientId.equals(texto(dados, "azp")))
                        || !dados.getAsJsonPrimitive("iat").isNumber() || !dados.getAsJsonPrimitive("exp").isNumber()
                        || expira <= agora || expira <= emitido || emitido > agora + 60 || emitido < agora - 300
                        || !nonce.equals(texto(dados, "nonce"))
                        || !emailVerificado.isBoolean() || !emailVerificado.getAsBoolean()) throw rejeitar();
                return new IdentidadeGoogle(texto(dados, "sub"), texto(dados, "email"));
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw rejeitar();
            } catch (IOException | RuntimeException e) {
                throw rejeitar();
            }
        }

        private synchronized PublicKey chave(String kid)
                throws IOException, InterruptedException, GeneralSecurityException {
            if (!relogio.instant().isBefore(atualizarDepois)) {
                var jwks = JsonParser.parseString(fonte.obter()).getAsJsonObject().getAsJsonArray("keys");
                Map<String, PublicKey> novas = new HashMap<>();
                KeyFactory rsa = KeyFactory.getInstance("RSA");
                for (var item : jwks) {
                    JsonObject jwk = item.getAsJsonObject();
                    if (!"RSA".equals(texto(jwk, "kty")) || !"RS256".equals(texto(jwk, "alg"))
                            || !"sig".equals(texto(jwk, "use"))) continue;
                    BigInteger n = new BigInteger(1, BASE64.decode(texto(jwk, "n")));
                    BigInteger e = new BigInteger(1, BASE64.decode(texto(jwk, "e")));
                    novas.put(texto(jwk, "kid"), rsa.generatePublic(new RSAPublicKeySpec(n, e)));
                }
                chaves = Map.copyOf(novas);
                atualizarDepois = relogio.instant().plusSeconds(300);
            }
            PublicKey chave = chaves.get(kid);
            if (chave == null) throw rejeitar();
            return chave;
        }

        private static String buscarJwks() throws IOException, InterruptedException, GeneralSecurityException {
            HttpRequest pedido = HttpRequest.newBuilder(URI.create("https://www.googleapis.com/oauth2/v3/certs"))
                    .timeout(Duration.ofSeconds(10)).build();
            try (HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build()) {
                HttpResponse<String> resposta = http.send(pedido, HttpResponse.BodyHandlers.ofString());
                if (resposta.statusCode() != 200) throw rejeitar();
                return resposta.body();
            }
        }

        private static JsonObject lerParte(String parte) {
            return JsonParser.parseString(new String(BASE64.decode(parte), StandardCharsets.UTF_8)).getAsJsonObject();
        }

        private static String texto(JsonObject objeto, String campo) throws GeneralSecurityException {
            var valor = objeto.getAsJsonPrimitive(campo);
            if (valor == null || !valor.isString() || valor.getAsString().isBlank()) throw rejeitar();
            return valor.getAsString();
        }

        private static GeneralSecurityException rejeitar() {
            return new GeneralSecurityException("ID Token Google inválido ou não verificável.");
        }
    }
}
