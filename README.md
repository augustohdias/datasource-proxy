# datasource-proxy

Proxy MCP local entre a LLM e os seus bancos (MySQL, MongoDB e Qdrant).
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
- MongoDB em modo leitura:
  - Filtros, projeções, ordenação, pipelines e documentos chegam como Extended JSON (`{"_id": {"$oid": "..."}}`).
  - Cada operador e cada estágio passa por uma lista do que é permitido. O que não está na lista é negado.
  - Negados: `$where`, `$function`, `$accumulator`, `$out`, `$merge`, `$documents` e os estágios de introspecção do servidor (`$currentOp`, `$collStats`, `$indexStats`, ...).
  - `$lookup`, `$graphLookup` e `$unionWith` só alcançam coleções do escopo, inclusive dentro de `$facet` e de sub-pipelines. Coleções `system.*` nunca, nem com `*`.
  - Limites: 1000 documentos, 1 MB e 30 s. O proxy acrescenta um `$limit` ao fim de cada pipeline.
- Qdrant em modo leitura:
  - Filtros no formato do próprio Qdrant, em JSON. Cada chave passa por uma lista do que é permitido (`must`, `should`, `must_not`, `min_should`, `match`, `range`, `geo_*`, `has_id`, `nested`, ...). O que não está na lista é negado.
  - Busca por vetor ou pelo vetor de um ponto guardado (`qdrant_query`), paginação (`qdrant_scroll`) e contagem exata (`qdrant_count`).
  - Nomes de coleção só com letras, números, `_`, `-` e `.`, porque entram no caminho da URL.
  - A API key nunca segue um redirecionamento.
  - Limites: 1000 pontos, 1 MB e 30 s.
- Log de auditoria só de inclusão, com cada chamada, permitida ou negada. Cada escrita registra a sessão de 2FA que a autorizou.

## Escrita com 2FA

- O 2FA (TOTP) é obrigatório. Depois de criar a senha de administrador, a interface só abre a configuração do 2FA. Depois disso, o login pede senha e código.
- A escrita exige duas coisas:
  - a fonte em modo **leitura e escrita** no ambiente;
  - o ambiente **liberado** com um código do 2FA.
- A liberação vale 1 hora, contada desde o desbloqueio. Usar a sessão não estende o prazo. Reiniciar o proxy encerra todas as sessões.
- Formas de liberar:
  - `dsp unlock <ambiente> <código>` no terminal. No chat do Claude Code ou no remote control: `! dsp unlock prod 123456`.
  - A tela `/unlock` da interface.
  - Na hora: quando a LLM tenta escrever num ambiente travado, o Claude Code abre uma caixa (elicitation do MCP) pedindo o código. O código vai direto para o proxy, sem passar pela LLM; com ele certo, o ambiente fica liberado por 1 hora e a escrita roda. Recusando a caixa, a LLM recebe a negação com o comando acima.
  - Nome de ambiente com espaço vai entre aspas: `! dsp unlock 'Homologação - App' 123456`.
- Formas de encerrar antes: `dsp lock <ambiente>` ou o botão "Encerrar" no painel. Para ver as sessões abertas: `dsp status`.
- Cada código vale uma vez. Cinco códigos errados seguidos bloqueiam as liberações por 5 minutos.
- A LLM nunca recebe nem digita o código. Quando falta liberação, a escrita é negada com a instrução do comando para você rodar.
- Regras da escrita no MySQL:
  - Um `INSERT`, `UPDATE` ou `DELETE` por chamada, só em tabelas do escopo.
  - `UPDATE` e `DELETE` precisam de `WHERE`.
  - `REPLACE`, DDL (`DROP`, `ALTER`, `CREATE`, `TRUNCATE`, `RENAME`), `GRANT`, `LOAD DATA` e `CALL` são sempre negados.
  - A escrita roda numa transação. Se alterar mais linhas que o limite do ambiente (padrão 100), o proxy desfaz e nega. Linhas alteradas por `ON DELETE CASCADE` ou por triggers não entram na conta do MySQL.
- Regras da escrita no MongoDB (`mongodb_insert`, `mongodb_update`, `mongodb_delete`):
  - Update e delete precisam de filtro não vazio.
  - Update só com operadores de campo (`$set`, `$unset`, `$inc`, `$mul`, `$min`, `$max`, `$rename`, `$currentDate`, `$push`, `$addToSet`, `$pull`, `$pullAll`, `$pop`). Substituição de documento, update com pipeline e upsert são negados.
  - Insert aceita no máximo o limite do ambiente em documentos por chamada. Campos começando com `$` são negados.
  - Limite sem transação: o proxy busca os `_id` que o filtro alcança, até o limite mais um. Se passar do limite, nada é escrito. Se não passar, a escrita usa o filtro **e** a lista de `_id`, então nunca toca mais documentos que o limite, mesmo que outros passem a casar com o filtro no meio do caminho.

- Regras da escrita no Qdrant (`qdrant_upsert`, `qdrant_set_payload`, `qdrant_delete`):
  - Upsert aceita no máximo o limite do ambiente em pontos por chamada. Um ponto com id existente é substituído. O log guarda só os ids, sem vetores nem payload.
  - Set payload e delete precisam de filtro com pelo menos uma condição. Para apagar por id, use `{"must": [{"has_id": [1, 2]}]}`.
  - O limite funciona como no MongoDB: o proxy busca os ids, nega se passar do limite e escreve com o filtro **e** `has_id`.

## Campos protegidos

Em cada fonte do ambiente, liste os campos que a LLM nunca pode ver nem usar, um por linha:

```
creators.email
creators.contact.phone
*.cpf
```

`*.campo` vale para todas as tabelas ou coleções da fonte. Proteger um campo protege também o que está dentro dele (`contact` protege `contact.phone`), e citar o campo pai conta como citar o protegido.

- **MySQL:** qualquer uso da coluna é negado: no SELECT, WHERE, JOIN, GROUP BY, ORDER BY, em funções e no SET. `SELECT *` e `t.*` numa tabela com coluna protegida também são negados; liste as colunas. `NATURAL JOIN` e `USING` na coluna também. Uma coluna sem prefixo conta como protegida se qualquer tabela da consulta protege esse nome.
- **MongoDB:** cada leitura começa com um `$unset` dos campos protegidos, inclusive nos documentos que chegam por `$lookup` e `$unionWith`. O campo some do resultado, e um filtro sobre ele não casa com nada (`$$ROOT` e `$objectToArray` também não o veem). Com coleção protegida, o `find` roda como pipeline. `$graphLookup` e `$geoNear` nessas coleções, e `$lookup` com `foreignField` protegido, são negados.
- **Qdrant:** as leituras pedem o payload com `exclude` dos campos protegidos. Filtros sobre eles são negados, porque o Qdrant filtra o payload guardado e a resposta revelaria o valor.
- **Escritas:** update e delete com filtro ou alteração que cite um campo protegido são negados, porque a contagem de linhas alteradas responderia um palpite. Insert e upsert podem gravar o campo.
- A LLM vê a lista de campos protegidos em `describe_environment`.

## Skills em markdown

Você pode escrever um guia completo em markdown. Configure a pasta na tela **Skills**. Ela precisa ter três subpastas:

```
skills/
  sql/       tabelas MySQL
  mongodb/   coleções MongoDB
  qdrant/    coleções Qdrant
```

Cada arquivo `.md` começa com um cabeçalho:

```markdown
---
collection: campaigns     # ou table:
environment: prod
database: db-app-prod # opcional; se vier, precisa ser o banco da conexão
---
O que a tabela guarda, como liga nas outras, quais filtros usar.
```

- **Uma skill descreve, mas não libera.** A LLM só vê a skill de um objeto que está no escopo do ambiente. Assim, quem consegue escrever na pasta não amplia o acesso.
- A tela Skills mostra cada arquivo: **ativa**, **fora do escopo** (com o que falta liberar) ou **ignorado** (cabeçalho inválido, arquivo duplicado, maior que 64 KB ou link simbólico).
- A LLM vê quais objetos têm skill em `describe_environment` e lê cada uma com `read_skill`.
- Os arquivos são lidos a cada chamada. Edite e salve, sem reiniciar o proxy.
- Há um exemplo em `examples/skills`.

## Limites do que o proxy protege

O proxy controla o caminho MCP: o que a LLM pede pelas ferramentas. Um processo que roda com o seu usuário do sistema também consegue ler o keyring e o arquivo de dados. Isso inclui um terminal que a LLM controla. Para que a LLM não tenha esse caminho, não dê a ela shell livre nas sessões em que ela usa o proxy, ou rode o proxy com outro usuário do sistema.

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
   - Qdrant: a tela pede só host, porta (6333 por padrão), API key e TLS. Prefira uma key só de leitura (`read_only_api_key`) para ambientes sem escrita.
   - MongoDB: cole a connection string do Compass ou do Atlas (`mongodb://` ou `mongodb+srv://`), com o banco depois do host. A senha sai da string e vai para o cofre; ao editar, a string volta sem ela, e uma string sem senha mantém a guardada. O TLS vem de `tls=` (o `mongodb+srv` liga por padrão), o `authSource` padrão do SRV é `admin`, e só passam as opções de uma lista fechada, como `replicaSet`, `retryWrites` e `w`.
2. **Ambientes:** dê um nome (ex.: `prod`) e marque as conexões. Em cada uma, marque "Todas as tabelas" (ou coleções) ou busque e adicione uma a uma as que a LLM pode ver; a busca lista o que existe no datasource. Sem nenhuma, nada é liberado. Instruções de uso de cada tabela ficam nas skills.
3. **Auditoria:** veja tudo o que a LLM pediu e o que o proxy fez.

Prefira cadastrar um usuário de banco só de leitura. O proxy já barra escritas, e o usuário de leitura é uma segunda barreira.

