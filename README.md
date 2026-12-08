# EmpreendeJá — SQLite + Flask

Aplicação demonstrativa com persistência real no servidor usando **SQLite acessado pelo módulo `sqlite3` do Python**. Não utiliza `localStorage`, IndexedDB ou banco de dados em JavaScript.

## Executar localmente

1. Instale Python 3.10 ou superior.
2. Crie e ative um ambiente virtual.
3. Instale as dependências:

   ```bash
   pip install -r requirements.txt
   ```

4. Copie `.env.example` para `.env` e defina uma `SECRET_KEY` forte.
5. Inicie:

   ```bash
   python app.py
   ```

6. Acesse `http://127.0.0.1:5000` e cadastre a empresa na opção **Cadastrar nova empresa**.

O arquivo SQLite é criado automaticamente em `instance/empreendeja.sqlite3`.

## Deploy no Render

- Build command: `pip install -r requirements.txt`
- Start command: `gunicorn app:app`

**Persistência:** no Render, o sistema de arquivos padrão pode ser efêmero. Para preservar o SQLite entre reinicializações e deploys, configure um Persistent Disk e defina `DATABASE_PATH` para um caminho dentro do disco, por exemplo `/var/data/empreendeja.sqlite3`. Para múltiplas instâncias ou maior volume, prefira PostgreSQL.

## Banco de dados

As tabelas `empresas`, `usuarios`, `clientes`, `produtos` e `pedidos` são criadas automaticamente. Os registros operacionais possuem `empresa_id`, e as consultas/alterações são limitadas à empresa do usuário autenticado.

As senhas são armazenadas com hash seguro (Werkzeug), nunca em texto puro. Não há credenciais administrativas fixas: o primeiro acesso deve ser feito pelo cadastro da empresa.

## Funcionalidades incluídas

- Cadastro de empresa e usuário administrador.
- Login e encerramento de sessão.
- Cadastro, listagem e exclusão de clientes, produtos e pedidos.
- Edição via API para os três recursos.
- Baixa demonstrativa de estoque ao registrar pedido.
- Resumo de faturamento e custo estimado do estoque.
- Isolamento de dados por empresa no backend.

O chat do Professor IA permanece como interface demonstrativa; não há provedor de IA configurado nesta versão.
