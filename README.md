# Mensageria Segura Multi-Cliente

Aplicação Java de terminal com criptografia ponta a ponta, TLS 1.3 e login Google por OpenID Connect. O servidor autentica usuários, distribui chaves públicas e encaminha mensagens. O conteúdo é cifrado e decifrado pelos clientes.

Projeto acadêmico dos Trabalhos Práticos 3 e 4 de Segurança da Informação.

## Funcionamento

1. O cliente estabelece TLS 1.3 e verifica o certificado e o hostname do servidor pela confiança padrão do Java.
2. O usuário faz login Google no navegador. O servidor valida a assinatura e os campos do ID Token antes de liberar a sessão.
3. O handshake do TP3 registra a chave pública X25519 e verifica a assinatura RSA do servidor dentro do canal TLS.
4. Os clientes derivam chaves E2E com X25519 e HKDF-SHA256 e trocam mensagens usando AES-128-GCM.

## Requisitos

- JDK 21 ou superior, com `java`, `javac` e `keytool` disponíveis.
- `curl` para baixar Gson na primeira compilação.
- Internet para o login Google e consulta às chaves públicas do Google.
- Credencial OAuth Google do tipo **Desktop app**.
- Certificado Let's Encrypt e sua chave privada em PKCS12 (`.p12` ou `.pfx`).

## Certificados

A emissão do certificado TLS é feita **antes da execução da aplicação**, usando um cliente ACME. O código Java carrega um arquivo existente; ele não solicita nem baixa certificados do Let's Encrypt.

No Windows, uma opção é o [Posh-ACME com o plugin DuckDNS](https://poshac.me/docs/latest/Plugins/DuckDNS/). A validação DNS-01 comprova o controle do endereço por um registro TXT no DNS público. O Posh-ACME gera um `fullchain.pfx` contendo chave privada e cadeia. Copie esse arquivo para o computador do servidor, por exemplo com o nome `tls-letsencrypt.p12`. Nesse caso, a troca de extensão não exige conversão: o conteúdo já é PKCS12. A senha é a escolhida na emissão/exportação.

| Arquivo | Finalidade |
|---|---|
| `tls-letsencrypt.p12` | Certificado e chave privada do transporte TLS. Somente no servidor. |
| `server.p12` | Chave RSA e certificado usados nas assinaturas do protocolo TP3. Somente no servidor. |
| `server.crt` | Certificado público de assinatura do TP3, distribuído aos clientes por canal confiável. |

Para criar `server.p12` e `server.crt` uma única vez, defina `RELAY_KEYSTORE_PASSWORD` e execute `scripts/setup.bat` no Windows ou `bash scripts/setup.sh` no Linux/macOS. Preserve os arquivos existentes; substituir `server.p12` exige atualizar `server.crt` nos clientes.

Após renovar o certificado TLS, atualize o arquivo configurado no servidor e reinicie o processo.

## Configuração

Defina as variáveis no ambiente de cada terminal. [.env.example](.env.example) é uma referência; a aplicação não carrega esse arquivo automaticamente.

| Variável | Onde usar |
|---|---|
| `GOOGLE_OAUTH_CLIENT_ID` | Servidor e clientes, com o mesmo valor. |
| `GOOGLE_OAUTH_CLIENT_SECRET` | Cliente, quando exigido pela credencial Google. |
| `RELAY_KEYSTORE_PASSWORD` | Senha de `server.p12`, no servidor e no setup. |
| `RELAY_TLS_KEYSTORE` | Caminho do arquivo PKCS12 TLS, no servidor. |
| `RELAY_TLS_KEYSTORE_PASSWORD` | Senha desse arquivo TLS, no servidor. |

Configure a credencial Google como Desktop app, compatível com o callback local utilizado pelo cliente. Se a aplicação Google estiver em modo de teste, autorize as contas que poderão fazer login.

## Compilação

Windows/PowerShell:

```powershell
.\scripts\compilar.bat
```

Linux/macOS:

```bash
bash scripts/compilar.sh
```

As classes e Gson ficam em `out/`. Os scripts de execução incluem a dependência no classpath.

## Execução no Windows

Os exemplos usam `mensageria-da-equipe.duckdns.org`. Use sempre o hostname presente no certificado TLS. Inicie servidor e clientes em terminais separados, a partir da pasta do projeto.

### Servidor

```powershell
$senhaRsa = Read-Host 'Senha do server.p12' -AsSecureString
$env:RELAY_KEYSTORE_PASSWORD = [System.Net.NetworkCredential]::new('', $senhaRsa).Password

$senhaTls = Read-Host 'Senha do certificado TLS' -AsSecureString
$env:RELAY_TLS_KEYSTORE_PASSWORD = [System.Net.NetworkCredential]::new('', $senhaTls).Password
$env:RELAY_TLS_KEYSTORE = (Resolve-Path '.\tls-letsencrypt.p12').Path

$env:GOOGLE_OAUTH_CLIENT_ID = Read-Host 'Client ID Google'
.\scripts\executar.bat Servidor 5555 server.p12
```

### Cliente

Execute o bloco em cada terminal de cliente:

```powershell
$env:GOOGLE_OAUTH_CLIENT_ID = Read-Host 'Client ID Google'
$segredoGoogle = Read-Host 'Client secret Google, ou Enter se não houver' -AsSecureString
$env:GOOGLE_OAUTH_CLIENT_SECRET = [System.Net.NetworkCredential]::new('', $segredoGoogle).Password

.\scripts\executar.bat Cliente mensageria-da-equipe.duckdns.org 5555 server.crt
```

O cliente mostra o protocolo e a cipher suite negociados, o emissor e a validade do certificado TLS. Depois abre o navegador para login Google e informa o UUID da sessão autenticada.

No Linux/macOS, exporte as mesmas variáveis e execute `bash scripts/executar.sh Servidor 5555 server.p12` ou `bash scripts/executar.sh Cliente mensageria-da-equipe.duckdns.org 5555 server.crt`.

### Servidor e clientes no mesmo computador

Configure a resolução local do nome certificado para `127.0.0.1`. No Windows, acrescente ao arquivo `C:\Windows\System32\drivers\etc\hosts`, com permissão de administrador:

```text
127.0.0.1 mensageria-da-equipe.duckdns.org
```

Esse mapeamento direciona a conexão local. A comprovação de controle feita na emissão do certificado usa o DNS público. Em computadores diferentes, o nome deve resolver para o IP alcançável do computador que executa o servidor.

## Uso e demonstrações

| Comando no cliente | Ação |
|---|---|
| `lista` | Lista os UUIDs dos outros clientes conectados. |
| `enviar <UUID> <texto>` | Envia uma mensagem E2E. |
| `teste-bitflip <UUID> <texto>` | Adultera a tag GCM para demonstrar a rejeição pelo destinatário. |
| `teste-replay <UUID> <texto>` | Envia o mesmo frame duas vezes para demonstrar a rejeição da repetição. |
| `teste-framing` | Envia tamanho inválido e encerra a conexão. |
| `sair` | Encerra o cliente. |

Para demonstrar, conecte dois clientes, faça os logins e troque mensagens nos dois sentidos. Use os comandos de adulteração e replay; deixe o framing por último, pois ele desconecta. Uma conexão com hostname diferente do certificado deve falhar no handshake TLS, antes do login.

## Segurança e limites

O servidor valida o ID Token pelas JWKS do Google, incluindo emissor, audiência, expiração, emissão, nonce e e-mail verificado. A chave privada X25519 permanece no cliente; o destinatário verifica a tag GCM e o contador anti-replay de cada par.

Chaves privadas, keystores e credenciais não são versionados. O servidor registra eventos e metadados de roteamento, sem registrar o conteúdo das mensagens. TLS protege o transporte, mas IPs e padrões de tráfego continuam observáveis.

O limite é de 100 sessões e 4096 bytes UTF-8 por mensagem. Não há persistência de mensagens nem rotação periódica das chaves E2E. Os clientes confiam na distribuição de chaves públicas pelo servidor.
