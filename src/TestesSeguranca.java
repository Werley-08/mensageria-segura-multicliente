import java.io.*;
import java.security.*;
import java.util.*;
import javax.net.ssl.SSLSocket;

public final class TestesSeguranca {
    private static int realizados = 0;
    private static void validar(boolean condicao, String nome) {
        if (!condicao) throw new AssertionError("FALHOU: " + nome);
        System.out.println("[OK] " + nome);
        realizados++;
    }
    private static boolean rejeita(RunnableTeste teste) {
        try { teste.rodar(); return false; } catch (Exception e) { return true; }
    }
    interface RunnableTeste { void rodar() throws Exception; }

    public static void main(String[] args) throws Exception {
        UUID a = UUID.randomUUID(), b = UUID.randomUUID();
        KeyPair alice = Criptografia.gerarX25519(), bob = Criptografia.gerarX25519();
        byte[] pka = Criptografia.publicaRaw(alice.getPublic());
        byte[] pkb = Criptografia.publicaRaw(bob.getPublic());
        validar(pka.length == 32 && pkb.length == 32, "X25519 públicas raw de 32 bytes");
        validar(Arrays.equals(Criptografia.ecdh(alice.getPrivate(), pkb),
                Criptografia.ecdh(bob.getPrivate(), pka)), "ECDH gera segredo igual nas duas pontas");

        byte[] salt = Criptografia.aleatorios(16);
        Par deA = new Par(a, b, alice.getPrivate(), pkb, salt);
        Par deB = new Par(b, a, bob.getPrivate(), pka, salt);
        byte[] ok = deA.montarMensagem("olá, E2E!");
        validar("olá, E2E!".equals(deB.lerMensagem(ok)), "AES-128-GCM ida: destinatário decifra");
        byte[] volta = deB.montarMensagem("resposta cifrada");
        validar("resposta cifrada".equals(deA.lerMensagem(volta)), "AES-128-GCM volta: destinatário decifra");
        validar(rejeita(() -> deB.lerMensagem(ok)), "Anti-replay: frame repetido rejeitado");

        byte[] adulterado = deA.montarMensagem("original");
        adulterado[adulterado.length - 1] ^= 1;
        validar(rejeita(() -> deB.lerMensagem(adulterado)), "Bitflip: tag GCM adulterada é rejeitada");
        byte[] validoAposBitflip = deA.montarMensagem("continua funcionando");
        validar("continua funcionando".equals(deB.lerMensagem(validoAposBitflip)),
                "Rejeição de bitflip não altera contador de recebimento");

        byte[] frameInvalido = new byte[4];
        java.nio.ByteBuffer.wrap(frameInvalido).putInt(Protocolo.MAX_FRAME + 1);
        validar(rejeita(() -> Protocolo.ler(new DataInputStream(new ByteArrayInputStream(frameInvalido)))),
                "Framing inválido: tamanho acima do limite rejeitado");
        validar(rejeita(() -> Protocolo.ler(new DataInputStream(new ByteArrayInputStream(
                new byte[] {0, 0, 0, 9, 1})))), "Framing truncado: conexão fecha com EOF");

        KeyPair rsa = KeyPairGenerator.getInstance("RSA").generateKeyPair();
        byte[] pkServidor = Criptografia.publicaRaw(Criptografia.gerarX25519().getPublic());
        byte[] registro = Criptografia.materialHandshake(pkServidor, pka, a, salt);
        byte[] assinatura = Criptografia.assinar(rsa.getPrivate(), registro);
        validar(Criptografia.verificar(rsa.getPublic(), registro, assinatura),
                "RSA-PSS SHA-256 valida assinatura");
        registro[0] ^= 1;
        validar(!Criptografia.verificar(rsa.getPublic(), registro, assinatura),
                "RSA-PSS rejeita alteração no registro");
        if (args.length > 0) {
            int porta = args.length > 1 ? Integer.parseInt(args[1]) : 5555;
            byte[] hello = java.nio.ByteBuffer.allocate(49).put(Protocolo.HELLO)
                    .put(Protocolo.uuidBytes(a)).put(pka).array();
            testarRejeicaoGoogle(args[0], porta, hello, "Servidor rejeita HELLO sem ID Token");
            byte[] tokenInvalido = Protocolo.montar(Protocolo.AUTH_TOKEN, new byte[]{'a', '.', 'b', '.', 'c'});
            testarRejeicaoGoogle(args[0], porta, tokenInvalido, "Servidor rejeita ID Token inválido");
        }
        System.out.println("\n" + realizados + " testes aprovados.");
    }

    private static void testarRejeicaoGoogle(String host, int porta, byte[] frame, String nome) throws Exception {
        try (SSLSocket socket = (SSLSocket) Cliente.fabricaTls().createSocket(host, porta)) {
            socket.setSoTimeout(10000);
            var parametros = socket.getSSLParameters();
            parametros.setProtocols(new String[]{"TLSv1.3"});
            parametros.setEndpointIdentificationAlgorithm("HTTPS");
            socket.setSSLParameters(parametros);
            socket.startHandshake();
            var entrada = new DataInputStream(socket.getInputStream());
            var saida = new DataOutputStream(socket.getOutputStream());
            if (Protocolo.ler(entrada)[0] != Protocolo.AUTH_CHALLENGE)
                throw new AssertionError("Servidor não iniciou o fluxo de autenticação Google");
            Protocolo.enviar(saida, frame);
            validar(entrada.read() == -1, nome);
        }
    }
}
