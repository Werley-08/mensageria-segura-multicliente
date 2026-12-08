import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import javax.net.ssl.*;

/** Integração TLS local com AC fictícia. Não emite certificados públicos. */
public final class TestesTls {
    private static final String SENHA = "senha-apenas-de-teste";
    private static int total;

    public static void main(String[] args) throws Exception {
        Path pasta = Files.createTempDirectory("tp4-tls-");
        System.out.println("Certificados fictícios e arquivos de teste em: " + pasta);
        System.out.println("Gerando AC e certificado localhost com keytool...");
        Path ca = pasta.resolve("ca.p12"), tls = pasta.resolve("tls.p12");
        Path caCrt = pasta.resolve("ca.crt"), leafCrt = pasta.resolve("localhost.crt");
        Path csr = pasta.resolve("localhost.csr"), trust = pasta.resolve("trust.p12");
        keytool("-genkeypair", "-alias", "ca", "-keyalg", "RSA", "-keysize", "2048",
                "-dname", "CN=AC ficticia TP4", "-ext", "bc=ca:true", "-validity", "2", "-keystore", ca.toString());
        keytool("-exportcert", "-rfc", "-alias", "ca", "-keystore", ca.toString(), "-file", caCrt.toString());
        keytool("-genkeypair", "-alias", "tls", "-keyalg", "RSA", "-keysize", "2048",
                "-dname", "CN=localhost", "-validity", "2", "-keystore", tls.toString());
        keytool("-certreq", "-alias", "tls", "-keystore", tls.toString(), "-file", csr.toString());
        keytool("-gencert", "-rfc", "-alias", "ca", "-keystore", ca.toString(), "-infile", csr.toString(),
                "-outfile", leafCrt.toString(), "-validity", "2", "-ext", "SAN=dns:localhost",
                "-ext", "KU=digitalSignature,keyEncipherment", "-ext", "EKU=serverAuth");
        keytool("-importcert", "-noprompt", "-alias", "ca", "-keystore", tls.toString(), "-file", caCrt.toString());
        keytool("-importcert", "-alias", "tls", "-keystore", tls.toString(), "-file", leafCrt.toString());
        keytool("-importcert", "-noprompt", "-alias", "ca", "-keystore", trust.toString(), "-file", caCrt.toString());
        KeyStore confianca = carregar(trust);
        TrustManagerFactory tm = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tm.init(confianca);
        SSLContext cliente = SSLContext.getInstance("TLSv1.3");
        cliente.init(null, tm.getTrustManagers(), null);
        SSLContext padrao = SSLContext.getInstance("TLSv1.3");
        padrao.init(null, null, null);
        SSLContext servidor = Tls.servidor(tls, SENHA.toCharArray());
        validar(negociar(servidor, cliente, "localhost", false).equals("TLSv1.3"), "TLS 1.3 com cadeia e hostname corretos");
        rejeitarTls(() -> negociar(servidor, cliente, "127.0.0.1", false), "Hostname incorreto rejeitado");
        rejeitarTls(() -> negociar(servidor, padrao, "localhost", false), "AC fictícia rejeitada pela confiança padrão");
        rejeitarTls(() -> negociar(servidor, cliente, "localhost", true), "TLS 1.2 rejeitado");

        KeyStore origem = carregar(tls);
        PrivateKey chave = (PrivateKey) origem.getKey("tls", SENHA.toCharArray());
        Path privkey = pasta.resolve("privkey.pem"), fullchain = pasta.resolve("fullchain.pem");
        Files.writeString(privkey, pem("PRIVATE KEY", chave.getEncoded()), StandardCharsets.US_ASCII);
        StringBuilder cadeiaPem = new StringBuilder();
        for (Certificate certificado : origem.getCertificateChain("tls"))
            cadeiaPem.append(pem("CERTIFICATE", certificado.getEncoded()));
        Files.writeString(fullchain, cadeiaPem, StandardCharsets.US_ASCII);
        rejeitarImportacao(() -> PrepararTls.preparar(fullchain, privkey, pasta.resolve("nao-confiavel.p12"), SENHA.toCharArray()),
                "Importação rejeita cadeia sem confiança pública");
        String anterior = System.getProperty("javax.net.ssl.trustStore");
        String senhaAnterior = System.getProperty("javax.net.ssl.trustStorePassword");
        System.setProperty("javax.net.ssl.trustStore", trust.toString());
        System.setProperty("javax.net.ssl.trustStorePassword", SENHA);
        try {
            Path convertido = pasta.resolve("convertido.p12");
            PrepararTls.preparar(fullchain, privkey, convertido, SENHA.toCharArray());
            KeyStore resultado = carregar(convertido);
            validar(resultado.isKeyEntry("tls") && resultado.getCertificateChain("tls").length == 2,
                    "PEM PKCS#8 convertido em PKCS12 com cadeia completa");
            byte[] original = Files.readAllBytes(convertido);
            rejeitarImportacao(() -> PrepararTls.preparar(fullchain, privkey, convertido, SENHA.toCharArray()),
                    "Keystore existente preservado");
            validar(Arrays.equals(original, Files.readAllBytes(convertido)), "Recusa de sobrescrita preserva os bytes");
            rejeitarImportacao(() -> PrepararTls.preparar(leafCrt, privkey, pasta.resolve("sem-cadeia.p12"), SENHA.toCharArray()),
                    "Certificado sem intermediário rejeitado");
            PrivateKey outra = (PrivateKey) carregar(ca).getKey("ca", SENHA.toCharArray());
            Path errada = pasta.resolve("outra-chave.pem");
            Files.writeString(errada, pem("PRIVATE KEY", outra.getEncoded()), StandardCharsets.US_ASCII);
            rejeitarImportacao(() -> PrepararTls.preparar(fullchain, errada, pasta.resolve("chave-errada.p12"), SENHA.toCharArray()),
                    "Chave que não corresponde ao certificado rejeitada");
        } finally {
            restaurar("javax.net.ssl.trustStore", anterior);
            restaurar("javax.net.ssl.trustStorePassword", senhaAnterior);
        }
        testarServidor(pasta, ca, tls, cliente);
        System.out.println("\n" + total + " testes TLS aprovados (AC local fictícia).");
        System.out.println("Os certificados fictícios expiram em dois dias; não use na demonstração final.");
    }

    private static void testarServidor(Path pasta, Path ca, Path tls, SSLContext cliente) throws Exception {
        KeyStore raiz = carregar(ca);
        KeyStore rsa = KeyStore.getInstance("PKCS12");
        rsa.load(null, SENHA.toCharArray());
        rsa.setKeyEntry("servidor", raiz.getKey("ca", SENHA.toCharArray()), SENHA.toCharArray(),
                raiz.getCertificateChain("ca"));
        Path arquivoRsa = pasta.resolve("servidor-teste.p12");
        try (var out = Files.newOutputStream(arquivoRsa)) { rsa.store(out, SENHA.toCharArray()); }
        int porta;
        try (var reserva = new java.net.ServerSocket(0)) { porta = reserva.getLocalPort(); }
        boolean windows = System.getProperty("os.name").startsWith("Windows");
        String java = Path.of(System.getProperty("java.home"), "bin", windows ? "java.exe" : "java").toString();
        Path log = pasta.resolve("servidor.log");
        ProcessBuilder processo = new ProcessBuilder(java, "-Dstdout.encoding=UTF-8", "-cp",
                System.getProperty("java.class.path"), "Servidor", Integer.toString(porta), arquivoRsa.toString());
        processo.environment().put("RELAY_KEYSTORE_PASSWORD", SENHA);
        processo.environment().put("RELAY_TLS_KEYSTORE", tls.toString());
        processo.environment().put("RELAY_TLS_KEYSTORE_PASSWORD", SENHA);
        processo.environment().put("GOOGLE_OAUTH_CLIENT_ID", "aplicacao-ficticia-de-teste");
        Process servidor = processo.redirectErrorStream(true).redirectOutput(log.toFile()).start();
        try {
            long prazo = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
            while (System.nanoTime() < prazo && servidor.isAlive()
                    && !Files.readString(log).contains("Servidor relay com TLS")) Thread.sleep(50);
            if (!servidor.isAlive() || !Files.readString(log).contains("Servidor relay com TLS"))
                throw new AssertionError("Servidor de teste não iniciou: " + Files.readString(log));
            rejeitarLogin(cliente, porta, Protocolo.montar(Protocolo.HELLO, new byte[48]),
                    "Servidor real rejeita HELLO sem autenticação");
            rejeitarLogin(cliente, porta, Protocolo.montar(Protocolo.AUTH_TOKEN, "a.b.c".getBytes(StandardCharsets.US_ASCII)),
                    "Servidor real rejeita ID Token inválido");
        } finally {
            servidor.destroy();
            if (!servidor.waitFor(5, TimeUnit.SECONDS)) servidor.destroyForcibly().waitFor();
        }
    }

    private static void rejeitarLogin(SSLContext cliente, int porta, byte[] frame, String nome) throws Exception {
        try (SSLSocket socket = (SSLSocket) cliente.getSocketFactory().createSocket("localhost", porta)) {
            socket.setSoTimeout(10000);
            Tls.configurar(socket);
            socket.startHandshake();
            var entrada = new java.io.DataInputStream(socket.getInputStream());
            var saida = new java.io.DataOutputStream(socket.getOutputStream());
            validar(Protocolo.ler(entrada)[0] == Protocolo.AUTH_CHALLENGE, "Servidor desafia o login antes de aceitar HELLO");
            Protocolo.enviar(saida, frame);
            validar(entrada.read() == -1, nome);
        }
    }

    private static String negociar(SSLContext servidor, SSLContext cliente, String host, boolean tls12) throws Exception {
        try (SSLServerSocket listener = (SSLServerSocket) servidor.getServerSocketFactory().createServerSocket(0);
             var executor = Executors.newSingleThreadExecutor()) {
            Tls.configurar(listener);
            listener.setSoTimeout(10000);
            var recebido = executor.submit(() -> {
                try (SSLSocket socket = (SSLSocket) listener.accept()) {
                    socket.setSoTimeout(10000);
                    socket.startHandshake();
                } catch (java.io.IOException esperadoEmRejeicao) {
                    // O cliente ou o servidor encerra o handshake nos testes negativos.
                }
                return null;
            });
            try (SSLSocket socket = (SSLSocket) cliente.getSocketFactory().createSocket(host, listener.getLocalPort())) {
                socket.setSoTimeout(10000);
                if (tls12) socket.setEnabledProtocols(new String[]{"TLSv1.2"});
                else Tls.configurar(socket);
                socket.startHandshake();
                return socket.getSession().getProtocol();
            } finally {
                recebido.get(15, TimeUnit.SECONDS);
            }
        }
    }

    private static void keytool(String... argumentos) throws Exception {
        boolean windows = System.getProperty("os.name").startsWith("Windows");
        List<String> comando = new ArrayList<>();
        comando.add(Path.of(System.getProperty("java.home"), "bin", windows ? "keytool.exe" : "keytool").toString());
        comando.addAll(List.of(argumentos));
        comando.addAll(List.of("-storetype", "PKCS12", "-storepass", SENHA));
        Path log = Files.createTempFile("tp4-keytool-", ".log");
        Process processo = new ProcessBuilder(comando).redirectErrorStream(true)
                .redirectOutput(log.toFile()).start();
        processo.getOutputStream().close();
        if (!processo.waitFor(40, TimeUnit.SECONDS)) {
            processo.destroyForcibly();
            throw new IllegalStateException("Timeout no keytool " + argumentos[0] + ": " + Files.readString(log));
        }
        if (processo.exitValue() != 0)
            throw new IllegalStateException("keytool falhou: " + Files.readString(log));
        Files.deleteIfExists(log);
    }

    private static KeyStore carregar(Path caminho) throws Exception {
        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(caminho)) { ks.load(in, SENHA.toCharArray()); }
        return ks;
    }

    private static String pem(String tipo, byte[] bytes) {
        return "-----BEGIN " + tipo + "-----\n"
                + Base64.getMimeEncoder(64, new byte[]{'\n'}).encodeToString(bytes)
                + "\n-----END " + tipo + "-----\n";
    }

    @FunctionalInterface private interface Acao { void executar() throws Exception; }
    private static void rejeitarTls(Acao acao, String nome) throws Exception {
        boolean rejeitado = false;
        try { acao.executar(); } catch (SSLHandshakeException e) { rejeitado = true; }
        validar(rejeitado, nome);
    }
    private static void rejeitarImportacao(Acao acao, String nome) throws Exception {
        boolean rejeitado = false;
        try { acao.executar(); } catch (GeneralSecurityException | IllegalArgumentException e) { rejeitado = true; }
        validar(rejeitado, nome);
    }
    private static void validar(boolean condicao, String nome) {
        if (!condicao) throw new AssertionError(nome);
        System.out.println("[OK] " + nome);
        total++;
    }
    private static void restaurar(String nome, String valor) {
        if (valor == null) System.clearProperty(nome); else System.setProperty(nome, valor);
    }
}
