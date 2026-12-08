# Mensageria Segura Multi-Cliente

Aplicação Java de terminal com criptografia ponta a ponta, transporte TLS 1.3 e autenticação Google via OpenID Connect. O servidor autentica usuários, distribui chaves públicas e encaminha mensagens sem decifrar seu conteúdo.

Projeto acadêmico desenvolvido nos Trabalhos Práticos 3 e 4 de Segurança da Informação.

## Funcionalidades

- Criptografia E2E com X25519, HKDF-SHA256 e AES-128-GCM.
- Transporte TLS 1.3 com validação da cadeia de certificados e do hostname.
- Login Google com Authorization Code + PKCE e validação do ID Token pelas JWKS do Google.
- Handshake e atualizações de clientes assinados com RSA-PSS.
- Detecção de mensagens adulteradas, replay e frames inválidos.

## Requisitos

- JDK 21 ou superior, com `java`, `javac` e `keytool` no PATH.
- `curl` para baixar a dependência Gson na primeira compilação.
- Acesso à internet para autenticação Google e consulta às JWKS.
- Aplicação OAuth Google do tipo **Desktop app**.
- Hostname acessível pelos clientes e certificado TLS válido emitido pelo Let's Encrypt.

## Compilação

Windows (PowerShell):

```powershell
.\scripts\compilar.bat
```

Linux/macOS:

```bash
bash scripts/compilar.sh
```

As classes e a dependência Gson ficam em `out/`. Os scripts de execução incluem a dependência no classpath.

## Configuração

Defina as variáveis abaixo no ambiente de cada processo. O arquivo [.env.example](.env.example) serve como referência e não é carregado automaticamente.

| Variável | Onde configurar | Finalidade |
|---|---|---|
| `GOOGLE_OAUTH_CLIENT_ID` | Servidor e clientes | Identificador da aplicação Google; deve ser igual em ambos. |
| `GOOGLE_OAUTH_CLIENT_SECRET` | Cliente, quando exigido | Credencial usada na troca do código de autorização. |
| `RELAY_KEYSTORE_PASSWORD` | Servidor e geração das chaves RSA | Senha de `server.p12`. |
| `RELAY_TLS_KEYSTORE` | Servidor | Caminho do keystore TLS, por exemplo `tls-servidor.p12`. |
| `RELAY_TLS_KEYSTORE_PASSWORD` | Servidor e preparação do TLS | Senha do keystore TLS; mínimo de 6 caracteres no preparador. |

### Google

Configure a tela de consentimento e uma credencial **Desktop app**, compatível com o callback local de porta dinâmica utilizado pelo cliente. Se a aplicação estiver em modo de teste, adicione as contas que poderão fazer login como usuários de teste. Veja o [fluxo oficial para aplicativos desktop](https://developers.google.com/identity/protocols/oauth2/native-app).

### Certificado de assinatura

O protocolo mantém uma chave RSA de assinatura separada do certificado TLS. Com `RELAY_KEYSTORE_PASSWORD` definida, gere os arquivos uma única vez:

```powershell
.\scripts\setup.bat
```

No Linux/macOS, use `bash scripts/setup.sh`.

- `server.p12`: chave privada e certificado de assinatura; permanece no servidor.
- `server.crt`: certificado público; deve ser distribuído aos clientes por um canal confiável.

Os scripts preservam arquivos existentes. Se as chaves forem substituídas, atualize também o certificado nos clientes.

### Certificado TLS

Obtenha um certificado para o hostname do servidor usando o Let's Encrypt. A emissão exige comprovar o controle do endereço; consulte os [tipos de desafio disponíveis](https://letsencrypt.org/docs/challenge-types/).

Com `RELAY_TLS_KEYSTORE_PASSWORD` definida, converta a cadeia `fullchain.pem` e a chave privada `privkey.pem` para PKCS12. Substitua os caminhos pelos arquivos emitidos:

```powershell
.\scripts\executar.bat PrepararTls certificados/fullchain.pem certificados/privkey.pem tls-servidor.p12
```

No Linux/macOS:

```bash
bash scripts/executar.sh PrepararTls certificados/fullchain.pem certificados/privkey.pem tls-servidor.p12
```

O preparador verifica a cadeia, a validade e a correspondência da chave privada. Aceita chaves RSA ou EC em PEM PKCS#8 não criptografado e recusa sobrescrever o destino. Configure `RELAY_TLS_KEYSTORE` com o caminho do arquivo gerado. Após renovar o certificado, gere outro keystore e reinicie o servidor.

`server.crt` autentica as assinaturas do protocolo; o certificado Let's Encrypt autentica o transporte TLS. Os clientes usam a confiança padrão do Java para TLS. Deixe `RELAY_TLS_TRUSTSTORE` e `RELAY_TLS_TRUSTSTORE_PASSWORD` ausentes para essa configuração.

## Execução

Com as variáveis configuradas, inicie o servidor e cada cliente em terminais separados. Use no cliente o hostname presente no certificado TLS.

Windows:

```powershell
# Servidor
.\scripts\executar.bat Servidor 5555 server.p12

# Cliente
.\scripts\executar.bat Cliente chat.example.com 5555 server.crt
```

Linux/macOS:

```bash
# Servidor
bash scripts/executar.sh Servidor 5555 server.p12

# Cliente
bash scripts/executar.sh Cliente chat.example.com 5555 server.crt
```

Substitua `chat.example.com` pelo hostname configurado. A porta padrão é `5555`. Cada cliente abre o navegador para login Google e recebe um UUID de sessão após a autenticação.

| Comando do cliente | Ação |
|---|---|
| `lista` | Lista os UUIDs dos outros clientes conectados. |
| `enviar <UUID> <texto>` | Envia uma mensagem cifrada ao destinatário. |
| `teste-bitflip <UUID> <texto>` | Envia uma mensagem adulterada para verificar sua rejeição. |
| `teste-replay <UUID> <texto>` | Repete um frame para verificar a proteção contra replay. |
| `teste-framing` | Envia um tamanho inválido; a conexão é encerrada. |
| `sair` | Encerra o cliente. |

## Testes

```powershell
.\scripts\executar.bat TestesSeguranca
.\scripts\executar.bat TestesOidc
.\scripts\executar.bat TestesTls
```

No Linux/macOS, substitua `.\scripts\executar.bat` por `bash scripts/executar.sh`.

Os testes verificam criptografia, validação de tokens, TLS e rejeição de acessos inválidos. OIDC e TLS usam identidades e certificados fictícios nos testes automatizados.

Para conferir o certificado, o hostname e o protocolo de um servidor configurado:

```powershell
.\scripts\executar.bat VerificarTls chat.example.com 5555
```

A validação completa da integração exige conectar dois clientes com login Google real e trocar mensagens.

## Segurança e limites

Chaves privadas, keystores e credenciais ficam fora do versionamento. Somente o certificado público de assinatura é distribuído aos clientes. O servidor registra eventos e metadados de roteamento, sem registrar o conteúdo das mensagens.

O limite é de 100 sessões simultâneas e 4096 bytes UTF-8 por mensagem. Não há persistência de mensagens nem rotação periódica das chaves E2E. Os clientes confiam na distribuição de chaves públicas pelo servidor; TLS protege o transporte, mas não oculta IPs e padrões de tráfego.
