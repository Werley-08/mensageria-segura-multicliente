import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.cert.X509Certificate;
import java.util.Collections;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;

/** Configuração comum do transporte, independente das chaves E2E e RSA do TP3. */
final class Tls {
    private static final String[] SUITES = {
            "TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384"
    };

    private Tls() {}

    static SSLContext servidor(Path arquivo, char[] senha) throws Exception {
        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(arquivo)) {
            ks.load(in, senha);
        }
        int entradas = 0;
        for (String alias : Collections.list(ks.aliases())) {
            if (!ks.isKeyEntry(alias)) continue;
            entradas++;
            var cadeia = ks.getCertificateChain(alias);
            if (cadeia == null || cadeia.length == 0)
                throw new IllegalArgumentException("Keystore TLS sem cadeia de certificados.");
            for (var certificado : cadeia) ((X509Certificate) certificado).checkValidity();
        }
        if (entradas != 1)
            throw new IllegalArgumentException("O keystore TLS deve conter exatamente uma chave privada.");
        KeyManagerFactory chaves = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        chaves.init(ks, senha);
        SSLContext tls = SSLContext.getInstance("TLSv1.3");
        tls.init(chaves.getKeyManagers(), null, null);
        return tls;
    }

    static void configurar(SSLServerSocket socket) {
        socket.setEnabledProtocols(new String[]{"TLSv1.3"});
        socket.setEnabledCipherSuites(SUITES.clone());
    }

    static void configurar(SSLSocket socket) {
        SSLParameters parametros = socket.getSSLParameters();
        parametros.setProtocols(new String[]{"TLSv1.3"});
        parametros.setCipherSuites(SUITES.clone());
        parametros.setEndpointIdentificationAlgorithm("HTTPS");
        socket.setSSLParameters(parametros);
    }
}
