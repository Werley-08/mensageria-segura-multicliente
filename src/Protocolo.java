import java.io.*;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.UUID;

final class Protocolo {
    private Protocolo() {}

    static final int MAX_FRAME = 16_384;
    static final int MAX_TEXTO = 4096;
    static final byte HELLO = 1, HELLO_ACK = 2, PEER_ONLINE = 3,
                      E2E = 4, PEER_OFFLINE = 5, AUTH_CHALLENGE = 6, AUTH_TOKEN = 7, AUTH_OK = 8;
    static final int TAMANHO_E2E_MINIMO = 1 + 12 + 16 + 16 + 8 + 16;
    private static final int MAX_CLAIM = 1024;

    record SessaoAutenticada(UUID id, IdentidadeGoogle identidade) {}

    static byte[] montarAuthOk(UUID id, IdentidadeGoogle identidade) throws IOException {
        byte[] sub = identidade.sub().getBytes(StandardCharsets.UTF_8);
        byte[] email = identidade.email().getBytes(StandardCharsets.UTF_8);
        if (id.version() != 4 || sub.length == 0 || sub.length > MAX_CLAIM
                || email.length == 0 || email.length > MAX_CLAIM)
            throw new IOException("Identidade autenticada fora dos limites.");
        return ByteBuffer.allocate(1 + 16 + 2 + sub.length + 2 + email.length)
                .put(AUTH_OK).put(uuidBytes(id)).putShort((short) sub.length).put(sub)
                .putShort((short) email.length).put(email).array();
    }

    static SessaoAutenticada lerAuthOk(byte[] frame) throws IOException {
        if (frame.length < 23 || frame[0] != AUTH_OK)
            throw new IOException("Resposta de autenticação inválida.");
        ByteBuffer b = buffer(frame);
        b.get();
        UUID id = lerUuid(b);
        String sub = lerClaim(b), email = lerClaim(b);
        if (id.version() != 4 || b.hasRemaining())
            throw new IOException("Identificador ou dados de autenticação inválidos.");
        return new SessaoAutenticada(id, new IdentidadeGoogle(sub, email));
    }

    private static String lerClaim(ByteBuffer b) throws IOException {
        if (b.remaining() < 2) throw new IOException("Claim ausente.");
        int tamanho = Short.toUnsignedInt(b.getShort());
        if (tamanho == 0 || tamanho > MAX_CLAIM || b.remaining() < tamanho)
            throw new IOException("Comprimento de claim inválido.");
        byte[] bytes = new byte[tamanho];
        b.get(bytes);
        try {
            String valor = StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(bytes)).toString();
            if (valor.isBlank() || valor.chars().anyMatch(Character::isISOControl))
                throw new IOException("Claim inválido.");
            return valor;
        } catch (CharacterCodingException e) {
            throw new IOException("Claim não está em UTF-8 válido.", e);
        }
    }

    static byte[] ler(DataInputStream in) throws IOException {
        int tamanho = in.readInt();
        if (tamanho < 1 || tamanho > MAX_FRAME) {
            throw new IOException("Tamanho de frame inválido: " + tamanho);
        }
        byte[] quadro = new byte[tamanho];
        in.readFully(quadro);
        return quadro;
    }

    static void enviar(DataOutputStream out, byte[] quadro) throws IOException {
        if (quadro.length < 1 || quadro.length > MAX_FRAME) {
            throw new IOException("Tamanho de frame fora dos limites");
        }
        synchronized (out) {
            out.writeInt(quadro.length);
            out.write(quadro);
            out.flush();
        }
    }

    static byte[] montar(byte tipo, byte[] dados) {
        return ByteBuffer.allocate(1 + dados.length).put(tipo).put(dados).array();
    }

    static UUID lerUuid(ByteBuffer b) {
        return new UUID(b.getLong(), b.getLong());
    }

    static void escreverUuid(ByteBuffer b, UUID id) {
        b.putLong(id.getMostSignificantBits()).putLong(id.getLeastSignificantBits());
    }

    static byte[] uuidBytes(UUID id) {
        ByteBuffer b = ByteBuffer.allocate(16).order(ByteOrder.BIG_ENDIAN);
        escreverUuid(b, id);
        return b.array();
    }

    static byte[] longBytes(long valor) {
        return ByteBuffer.allocate(8).putLong(valor).array();
    }

    static ByteBuffer buffer(byte[] dados) {
        return ByteBuffer.wrap(dados).order(ByteOrder.BIG_ENDIAN);
    }
}
