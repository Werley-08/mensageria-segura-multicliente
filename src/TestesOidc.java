import com.google.gson.JsonObject;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.interfaces.RSAPublicKey;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Arrays;
import java.util.Base64;
import java.util.UUID;

/** Testes offline com emissor fictício: nenhuma credencial Google é usada. */
public final class TestesOidc {
    private static final Base64.Encoder B64 = Base64.getUrlEncoder().withoutPadding();
    private static final String AUDIENCIA = "aplicacao-de-teste.apps.googleusercontent.com";
    private static final String NONCE = "nonce-da-conexao-de-teste";
    private static final Instant AGORA = Instant.parse("2026-01-01T12:00:00Z");
    private static int total;

    public static void main(String[] args) throws Exception {
        KeyPairGenerator gerador = KeyPairGenerator.getInstance("RSA");
        gerador.initialize(2048);
        KeyPair emissor = gerador.generateKeyPair();
        JsonObject jwk = new JsonObject();
        RSAPublicKey publica = (RSAPublicKey) emissor.getPublic();
        jwk.addProperty("kid", "chave-teste");
        jwk.addProperty("kty", "RSA");
        jwk.addProperty("alg", "RS256");
        jwk.addProperty("use", "sig");
        jwk.addProperty("n", B64.encodeToString(publica.getModulus().toByteArray()));
        jwk.addProperty("e", B64.encodeToString(publica.getPublicExponent().toByteArray()));
        String jwks = "{\"keys\":[" + jwk + "]}";
        IdentidadeGoogle.Validador validador = new IdentidadeGoogle.Validador(AUDIENCIA,
                Clock.fixed(AGORA, ZoneOffset.UTC), () -> jwks);
        JsonObject header = new JsonObject();
        header.addProperty("alg", "RS256");
        header.addProperty("kid", "chave-teste");
        IdentidadeGoogle identidade = validador.validar(assinar(header, claims(), emissor), NONCE);
        validar(identidade.equals(new IdentidadeGoogle("usuario-teste", "teste@example.org")),
                "ID Token assinado e claims válidos aceitos");

        for (String campo : new String[]{"iss", "aud", "nonce", "sub", "email", "iat", "exp", "email_verified"}) {
            JsonObject dados = claims();
            dados.remove(campo);
            rejeitar(() -> validador.validar(assinar(header, dados, emissor), NONCE), "Claim obrigatório ausente: " + campo);
        }
        for (String campo : new String[]{"iss", "aud", "nonce", "azp"}) {
            JsonObject dados = claims();
            dados.addProperty(campo, "valor-incorreto");
            rejeitar(() -> validador.validar(assinar(header, dados, emissor), NONCE), "Claim incorreto: " + campo);
        }
        JsonObject expirado = claims();
        expirado.addProperty("exp", AGORA.getEpochSecond());
        rejeitar(() -> validador.validar(assinar(header, expirado, emissor), NONCE), "Token expirado rejeitado");
        JsonObject futuro = claims();
        futuro.addProperty("iat", AGORA.plusSeconds(61).getEpochSecond());
        rejeitar(() -> validador.validar(assinar(header, futuro, emissor), NONCE), "iat no futuro rejeitado");
        JsonObject antigo = claims();
        antigo.addProperty("iat", AGORA.minusSeconds(301).getEpochSecond());
        rejeitar(() -> validador.validar(assinar(header, antigo, emissor), NONCE), "Token antigo rejeitado");
        JsonObject semVerificacao = claims();
        semVerificacao.addProperty("email_verified", false);
        rejeitar(() -> validador.validar(assinar(header, semVerificacao, emissor), NONCE), "E-mail não verificado rejeitado");
        JsonObject tipoIncorreto = claims();
        tipoIncorreto.addProperty("exp", Long.toString(AGORA.plusSeconds(3600).getEpochSecond()));
        rejeitar(() -> validador.validar(assinar(header, tipoIncorreto, emissor), NONCE), "exp textual rejeitado");
        JsonObject boolTextual = claims();
        boolTextual.addProperty("email_verified", "true");
        rejeitar(() -> validador.validar(assinar(header, boolTextual, emissor), NONCE), "email_verified textual rejeitado");
        JsonObject semAlgoritmo = header.deepCopy();
        semAlgoritmo.addProperty("alg", "none");
        rejeitar(() -> validador.validar(assinar(semAlgoritmo, claims(), emissor), NONCE), "alg=none rejeitado");
        JsonObject kidIncorreto = header.deepCopy();
        kidIncorreto.addProperty("kid", "desconhecida");
        rejeitar(() -> validador.validar(assinar(kidIncorreto, claims(), emissor), NONCE), "kid desconhecido rejeitado");
        KeyPair intruso = gerador.generateKeyPair();
        rejeitar(() -> validador.validar(assinar(header, claims(), intruso), NONCE), "Assinatura de outra chave rejeitada");
        String token = assinar(header, claims(), emissor);
        rejeitar(() -> validador.validar(token, "nonce-de-outra-conexao"), "Token de outra conexão rejeitado");

        UUID id = UUID.randomUUID();
        byte[] resposta = Protocolo.montarAuthOk(id, identidade);
        var sessao = Protocolo.lerAuthOk(resposta);
        validar(sessao.id().equals(id) && sessao.identidade().equals(identidade), "AUTH_OK preserva UUID, sub e e-mail");
        rejeitar(() -> Protocolo.lerAuthOk(Arrays.copyOf(resposta, resposta.length - 1)), "AUTH_OK truncado rejeitado");
        rejeitar(() -> Protocolo.lerAuthOk(Arrays.copyOf(resposta, resposta.length + 1)), "AUTH_OK com bytes extras rejeitado");
        rejeitar(() -> Protocolo.montarAuthOk(id, new IdentidadeGoogle("a".repeat(1025), "a@b")), "Claim excessivo rejeitado");
        System.out.println("\n" + total + " testes OIDC aprovados (offline, chaves fictícias).");
    }

    private static JsonObject claims() {
        JsonObject dados = new JsonObject();
        dados.addProperty("iss", "https://accounts.google.com");
        dados.addProperty("aud", AUDIENCIA);
        dados.addProperty("sub", "usuario-teste");
        dados.addProperty("email", "teste@example.org");
        dados.addProperty("email_verified", true);
        dados.addProperty("nonce", NONCE);
        dados.addProperty("iat", AGORA.minusSeconds(10).getEpochSecond());
        dados.addProperty("exp", AGORA.plusSeconds(3600).getEpochSecond());
        return dados;
    }

    private static String assinar(JsonObject header, JsonObject claims, KeyPair chaves) throws Exception {
        String material = B64.encodeToString(header.toString().getBytes(StandardCharsets.UTF_8)) + "."
                + B64.encodeToString(claims.toString().getBytes(StandardCharsets.UTF_8));
        Signature assinatura = Signature.getInstance("SHA256withRSA");
        assinatura.initSign(chaves.getPrivate());
        assinatura.update(material.getBytes(StandardCharsets.US_ASCII));
        return material + "." + B64.encodeToString(assinatura.sign());
    }

    @FunctionalInterface private interface Acao { void executar() throws Exception; }

    private static void rejeitar(Acao acao, String nome) throws Exception {
        boolean rejeitado = false;
        try { acao.executar(); } catch (GeneralSecurityException | java.io.IOException e) { rejeitado = true; }
        validar(rejeitado, nome);
    }

    private static void validar(boolean condicao, String nome) {
        if (!condicao) throw new AssertionError(nome);
        System.out.println("[OK] " + nome);
        total++;
    }
}
