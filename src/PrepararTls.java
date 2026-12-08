import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509TrustManager;

/** Importa fullchain.pem + privkey.pem (PKCS#8) sem precisar de OpenSSL. */
public final class PrepararTls {
    public static void main(String[] args) throws Exception {
        if (args.length != 3)
            throw new IllegalArgumentException("Uso: PrepararTls fullchain.pem privkey.pem saida.p12 (arquivo novo)");
        String senha = System.getenv("RELAY_TLS_KEYSTORE_PASSWORD");
        if (senha == null || senha.length() < 6)
            throw new IllegalArgumentException("Defina RELAY_TLS_KEYSTORE_PASSWORD com pelo menos 6 caracteres.");
        preparar(Path.of(args[0]), Path.of(args[1]), Path.of(args[2]), senha.toCharArray());
        System.out.println("Keystore TLS criado com chave privada e cadeia validada: " + args[2]);
        System.out.println("Configure RELAY_TLS_KEYSTORE com esse caminho e reinicie o servidor.");
    }

    static void preparar(Path fullchain, Path privkey, Path destino, char[] senha) throws Exception {
        if (Files.exists(destino))
            throw new IllegalArgumentException("O destino já existe. Use outro nome para preservar o keystore atual.");
        X509Certificate[] cadeia;
        try (InputStream in = Files.newInputStream(fullchain)) {
            cadeia = CertificateFactory.getInstance("X.509").generateCertificates(in)
                    .toArray(X509Certificate[]::new);
        }
        if (cadeia.length < 2)
            throw new GeneralSecurityException("Use fullchain.pem: certificado do servidor seguido dos intermediários.");
        for (X509Certificate certificado : cadeia) certificado.checkValidity();
        for (int i = 0; i < cadeia.length - 1; i++) {
            if (!cadeia[i].getIssuerX500Principal().equals(cadeia[i + 1].getSubjectX500Principal()))
                throw new GeneralSecurityException("Cadeia TLS fora de ordem.");
            cadeia[i].verify(cadeia[i + 1].getPublicKey());
        }
        if (cadeia[0].getBasicConstraints() != -1)
            throw new GeneralSecurityException("O primeiro certificado deve ser o do servidor, não o da AC.");
        TrustManagerFactory fabrica = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        fabrica.init((KeyStore) null);
        X509TrustManager confianca = Arrays.stream(fabrica.getTrustManagers())
                .filter(X509TrustManager.class::isInstance).map(X509TrustManager.class::cast)
                .findFirst().orElseThrow();
        String tipoAutenticacao = cadeia[0].getPublicKey().getAlgorithm().equals("EC")
                ? "ECDHE_ECDSA" : "ECDHE_RSA";
        confianca.checkServerTrusted(cadeia, tipoAutenticacao);

        PrivateKey chave = lerChave(privkey, cadeia[0].getPublicKey().getAlgorithm());
        String algoritmo = switch (chave.getAlgorithm()) {
            case "RSA" -> "SHA256withRSA";
            case "EC" -> "SHA256withECDSA";
            default -> throw new GeneralSecurityException("Use chave RSA ou EC no certificado TLS.");
        };
        byte[] prova = Criptografia.aleatorios(32);
        Signature assinatura = Signature.getInstance(algoritmo);
        assinatura.initSign(chave);
        assinatura.update(prova);
        byte[] resultado = assinatura.sign();
        assinatura.initVerify(cadeia[0].getPublicKey());
        assinatura.update(prova);
        if (!assinatura.verify(resultado))
            throw new GeneralSecurityException("A chave privada não corresponde ao certificado TLS.");
        KeyStore ks = KeyStore.getInstance("PKCS12");
        ks.load(null, senha);
        ks.setKeyEntry("tls", chave, senha, cadeia);
        // CREATE_NEW impede sobrescrever inclusive em caso de duas execuções simultâneas.
        try (OutputStream out = Files.newOutputStream(destino, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE)) {
            ks.store(out, senha);
        } finally {
            Arrays.fill(senha, '\0');
        }
    }

    private static PrivateKey lerChave(Path arquivo, String algoritmo) throws Exception {
        String pem = Files.readString(arquivo, StandardCharsets.US_ASCII).trim();
        if (!pem.startsWith("-----BEGIN PRIVATE KEY-----") || !pem.endsWith("-----END PRIVATE KEY-----"))
            throw new GeneralSecurityException("A chave deve estar em PEM PKCS#8 não criptografado (privkey.pem do Certbot).");
        byte[] der = Base64.getDecoder().decode(pem.replace("-----BEGIN PRIVATE KEY-----", "")
                .replace("-----END PRIVATE KEY-----", "").replaceAll("\\s", ""));
        try {
            return KeyFactory.getInstance(algoritmo).generatePrivate(new PKCS8EncodedKeySpec(der));
        } finally {
            Arrays.fill(der, (byte) 0);
        }
    }
}
