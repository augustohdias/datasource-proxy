# datasource-proxy

Proxy MCP local entre a LLM e os seus bancos (MySQL; MongoDB e Qdrant nas próximas fases).
A LLM nunca vê host, usuário ou senha: ela pede por **ambiente** e **fonte**, e o proxy decide.

## Regras de segurança

- **Tudo que não está liberado é negado.** Ambiente sem fonte, fonte sem tabelas liberadas, comando que o parser não entende: negado.
- Escuta só em `127.0.0.1`. A interface e o MCP recusam requisições com `Host` que não seja localhost, o que bloqueia DNS rebinding.
- Senhas das conexões criptografadas com AES-256-GCM. A chave-mestra fica no keyring do sistema (Secret Service), nunca no arquivo de dados.
- MCP protegido por token bearer. O token só autentica o cliente no proxy e não dá acesso a nenhuma senha.
- MySQL em modo leitura:
  - Um comando por chamada, analisado pelo parser do Vitess.
  - Só `SELECT` e `UNION`.
  - Toda tabela citada precisa estar no escopo do ambiente, inclusive em JOIN, subquery e CTE.
  - Negados: `INTO OUTFILE`, `FOR UPDATE`, `LOAD_FILE`, `SLEEP`, `BENCHMARK` e as funções de lock.
  - O comando roda numa transação `READ ONLY`, então o próprio servidor recusa qualquer escrita.
  - Limites: 1000 linhas, 1 MB e 30 s.
- Log de auditoria só de inclusão, com cada chamada, permitida ou negada.

## Instalação

Linux (systemd) e macOS (launchd), com os mesmos comandos:

```sh
make test install
make start
```

- **Linux:** o serviço é `datasource-proxy` no systemd do usuário. Veja os logs com `journalctl --user -u datasource-proxy`.
- **macOS:** o agente é `com.datasource-proxy` no launchd. Os logs ficam em `~/Library/Logs/datasource-proxy.log`. Na primeira vez, o macOS pergunta se o `dsp` pode acessar o Keychain: escolha "Sempre permitir". Depois de recompilar o binário, a pergunta pode voltar.

Para parar, use `make stop`. Para remover, use `make uninstall`; os dados em `~/.local/share/datasource-proxy` ficam.

Abra http://127.0.0.1:7878. Na primeira vez você cria a senha de administrador. O painel mostra o comando `claude mcp add` com o token.

## Uso

1. **Conexões:** cadastre host, porta, usuário, banco e senha. Use "Testar conexão" para conferir.
2. **Ambientes:** dê um nome (ex.: `prod`), marque as conexões e liste as tabelas liberadas, uma por linha:
   ```
   campaigns: uma linha por campanha; brand_id liga em brands
   creator_groups: grupos de criadores; campaign_id liga em campaigns
   ```
   A descrição chega à LLM e funciona como instrução de uso da tabela. `*` libera todas as tabelas do banco da conexão.
3. **Auditoria:** veja tudo o que a LLM pediu e o que o proxy fez.

Prefira cadastrar um usuário de banco só de leitura. O proxy já barra escritas, e o usuário de leitura é uma segunda barreira.

## Próximas fases

2. TOTP, sessão de escrita de 1 hora (`dsp unlock <ambiente> <código>` ou tela `/unlock`) e escrita no MySQL.
3. MongoDB.
4. Qdrant.
5. Mascaramento de colunas sensíveis.
