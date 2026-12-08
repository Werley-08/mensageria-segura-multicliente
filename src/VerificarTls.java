import java.net.InetSocketAddress;
import java.security.cert.X509Certificate;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;

/** Verifica somente o transporte, sem abrir navegador nem enviar ID Token. */
public final class VerificarTls {
    public static void main(String[] args) throws Exception {
        if (args.length < 1 || args.length > 2)
            throw new IllegalArgumentException("Uso: VerificarTls hostname [porta]");
        int porta = args.length == 2 ? Integer.parseInt(args[1]) : 5555;
        if (System.getenv("RELAY_TLS_TRUSTSTORE") != null
                || System.getProperty("javax.net.ssl.trustStore") != null)
            throw new IllegalArgumentException("Remova o truststore personalizado para verificar a confiança padrão do Java.");
        SSLContext contexto = SSLContext.getInstance("TLSv1.3");
        contexto.init(null, null, null);
        try (SSLSocket socket = (SSLSocket) contexto.getSocketFactory().createSocket()) {
            socket.connect(new InetSocketAddress(args[0], porta), 10000);
            socket.setSoTimeout(10000);
            Tls.configurar(socket);
            socket.startHandshake();
            var sessao = socket.getSession();
            var cadeia = sessao.getPeerCertificates();
            var certificado = (X509Certificate) cadeia[0];
            System.out.println("Cadeia validada pela confiança padrão do Java e hostname verificado: " + args[0]);
            System.out.println("Protocolo: " + sessao.getProtocol());
            System.out.println("Cipher suite: " + sessao.getCipherSuite());
            System.out.println("Emissor: " + certificado.getIssuerX500Principal());
            System.out.println("Válido até: " + certificado.getNotAfter().toInstant());
            System.out.println("Certificados recebidos: " + cadeia.length);
            System.out.println("Verificação TLS concluída. Login e mensagens E2E devem ser testados com Cliente.");
        }
    }
}
