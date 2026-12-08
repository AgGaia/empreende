
import os
import sqlite3
import logging
from contextlib import contextmanager
from functools import wraps
from datetime import datetime, timedelta
from decimal import Decimal, InvalidOperation

from flask import (
    Flask, render_template, request, redirect,
    url_for, session, jsonify, flash
)
from werkzeug.security import generate_password_hash, check_password_hash
from dotenv import load_dotenv


# ============================================================
# CONFIGURAÇÕES
# ============================================================

load_dotenv()

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
INSTANCE_DIR = os.path.join(BASE_DIR, "instance")
DATABASE = os.path.join(INSTANCE_DIR, "empreende.db")

os.makedirs(INSTANCE_DIR, exist_ok=True)

app = Flask(
    __name__,
    template_folder="templates",
    static_folder="static"
)

app.config.update(
    SECRET_KEY=os.getenv(
        "SECRET_KEY",
        "empreendeja-chave-local-altere-em-producao"
    ),
    PERMANENT_SESSION_LIFETIME=timedelta(days=30),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.getenv("COOKIE_SECURE", "0") == "1"
)

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

BANCO_INICIALIZADO = False


# ============================================================
# CONEXÃO SQLITE
# ============================================================

@contextmanager
def conectar_banco():
    conn = sqlite3.connect(DATABASE, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")

    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def inicializar_banco():
    global BANCO_INICIALIZADO

    if BANCO_INICIALIZADO:
        return

    os.makedirs(INSTANCE_DIR, exist_ok=True)

    with conectar_banco() as conn:
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS empresas (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                nome TEXT NOT NULL,
                email TEXT,
                telefone TEXT,
                documento TEXT,
                criado_em TEXT DEFAULT CURRENT_TIMESTAMP
            );

            CREATE TABLE IF NOT EXISTS usuarios (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                empresa_id INTEGER NOT NULL,
                nome TEXT NOT NULL,
                email TEXT NOT NULL UNIQUE,
                senha_hash TEXT NOT NULL,
                perfil TEXT DEFAULT 'admin',
                ativo INTEGER DEFAULT 1,
                criado_em TEXT DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (empresa_id) REFERENCES empresas(id)
            );

            CREATE TABLE IF NOT EXISTS clientes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                empresa_id INTEGER NOT NULL,
                nome TEXT NOT NULL,
                email TEXT,
                telefone TEXT,
                endereco TEXT,
                observacoes TEXT,
                criado_em TEXT DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (empresa_id) REFERENCES empresas(id)
            );

            CREATE TABLE IF NOT EXISTS produtos (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                empresa_id INTEGER NOT NULL,
                nome TEXT NOT NULL,
                descricao TEXT,
                categoria TEXT,
                quantidade REAL DEFAULT 0,
                custo REAL DEFAULT 0,
                preco REAL DEFAULT 0,
                estoque_minimo REAL DEFAULT 0,
                criado_em TEXT DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (empresa_id) REFERENCES empresas(id)
            );

            CREATE TABLE IF NOT EXISTS pedidos (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                empresa_id INTEGER NOT NULL,
                cliente_id INTEGER,
                produto_id INTEGER,
                produto TEXT NOT NULL,
                quantidade REAL DEFAULT 1,
                valor_unitario REAL DEFAULT 0,
                total REAL DEFAULT 0,
                status TEXT DEFAULT 'concluido',
                data TEXT DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (empresa_id) REFERENCES empresas(id),
                FOREIGN KEY (cliente_id) REFERENCES clientes(id),
                FOREIGN KEY (produto_id) REFERENCES produtos(id)
            );

            CREATE TABLE IF NOT EXISTS despesas (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                empresa_id INTEGER NOT NULL,
                descricao TEXT NOT NULL,
                categoria TEXT,
                valor REAL DEFAULT 0,
                data TEXT DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (empresa_id) REFERENCES empresas(id)
            );

            CREATE TABLE IF NOT EXISTS conversas (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                empresa_id INTEGER NOT NULL,
                usuario_id INTEGER NOT NULL,
                pergunta TEXT NOT NULL,
                resposta TEXT,
                data TEXT DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (empresa_id) REFERENCES empresas(id),
                FOREIGN KEY (usuario_id) REFERENCES usuarios(id)
            );

            CREATE INDEX IF NOT EXISTS idx_usuarios_empresa
                ON usuarios(empresa_id);

            CREATE INDEX IF NOT EXISTS idx_clientes_empresa
                ON clientes(empresa_id);

            CREATE INDEX IF NOT EXISTS idx_produtos_empresa
                ON produtos(empresa_id);

            CREATE INDEX IF NOT EXISTS idx_pedidos_empresa
                ON pedidos(empresa_id);

            CREATE INDEX IF NOT EXISTS idx_despesas_empresa
                ON despesas(empresa_id);
        """)

    BANCO_INICIALIZADO = True
    logger.info("Banco SQLite inicializado: %s", DATABASE)


@app.before_request
def preparar_banco():
    inicializar_banco()


# ============================================================
# FUNÇÕES AUXILIARES
# ============================================================

def usuario_atual():
    return {
        "id": session.get("usuario_id"),
        "empresa_id": session.get("empresa_id"),
        "nome": session.get("nome"),
        "email": session.get("email"),
        "perfil": session.get("perfil")
    }


def empresa_id():
    return session.get("empresa_id")


def exigir_login():
    def decorator(func):
        @wraps(func)
        def wrapper(*args, **kwargs):
            if not session.get("usuario_id"):
                if request.path.startswith("/api/"):
                    return jsonify({
                        "sucesso": False,
                        "erro": "Faça login para continuar."
                    }), 401

                return redirect(url_for("login"))

            return func(*args, **kwargs)
        return wrapper
    return decorator


def obter_json():
    return request.get_json(silent=True) or {}


def resposta_erro(mensagem, status=400):
    return jsonify({
        "sucesso": False,
        "erro": mensagem
    }), status


def valor_decimal(valor, padrao=0):
    try:
        if valor is None or str(valor).strip() == "":
            return float(padrao)

        numero = Decimal(str(valor).replace(",", "."))

        if not numero.is_finite():
            return float(padrao)

        return float(numero)

    except (InvalidOperation, ValueError, TypeError):
        return float(padrao)


# ============================================================
# INÍCIO
# ============================================================

@app.route("/")
def inicio():
    if session.get("usuario_id"):
        return redirect(url_for("dashboard"))

    return redirect(url_for("login"))


# ============================================================
# LOGIN
# ============================================================

@app.route("/login", methods=["GET", "POST"])
def login():

    if session.get("usuario_id") and request.method == "GET":
        return redirect(url_for("dashboard"))

    if request.method == "POST":

        email = request.form.get("email", "").strip().lower()
        senha = request.form.get("senha", "")

        if not email or not senha:
            flash("Informe seu e-mail e sua senha.", "erro")
            return render_template("login.html")

        with conectar_banco() as conn:
            usuario = conn.execute("""
                SELECT *
                FROM usuarios
                WHERE email = ?
                  AND ativo = 1
            """, (email,)).fetchone()

        if usuario and check_password_hash(
            usuario["senha_hash"], senha
        ):
            session.clear()

            session["usuario_id"] = usuario["id"]
            session["empresa_id"] = usuario["empresa_id"]
            session["nome"] = usuario["nome"]
            session["email"] = usuario["email"]
            session["perfil"] = usuario["perfil"]

            # Mantém a sessão por até 30 dias.
            session.permanent = True

            flash("Login realizado com sucesso!", "sucesso")
            return redirect(url_for("dashboard"))

        flash("E-mail ou senha incorretos.", "erro")

    return render_template("login.html")


# ============================================================
# CADASTRO
# ============================================================

@app.route("/cadastro", methods=["GET", "POST"])
def cadastro():

    if request.method == "POST":

        nome = request.form.get("nome", "").strip()
        empresa = request.form.get("empresa", nome).strip()
        email = request.form.get("email", "").strip().lower()
        senha = request.form.get("senha", "")

        if not nome or not empresa or not email or not senha:
            flash("Preencha todos os campos obrigatórios.", "erro")
            return render_template("cadastro.html")

        if len(senha) < 6:
            flash("A senha precisa ter pelo menos 6 caracteres.", "erro")
            return render_template("cadastro.html")

        senha_hash = generate_password_hash(senha)

        try:
            with conectar_banco() as conn:

                cursor = conn.execute("""
                    INSERT INTO empresas (nome, email)
                    VALUES (?, ?)
                """, (empresa, email))

                nova_empresa_id = cursor.lastrowid

                conn.execute("""
                    INSERT INTO usuarios (
                        empresa_id,
                        nome,
                        email,
                        senha_hash,
                        perfil
                    )
                    VALUES (?, ?, ?, ?, 'admin')
                """, (
                    nova_empresa_id,
                    nome,
                    email,
                    senha_hash
                ))

            flash(
                "Cadastro realizado com sucesso! Faça seu login.",
                "sucesso"
            )
            return redirect(url_for("login"))

        except sqlite3.IntegrityError:
            flash("Este e-mail já está cadastrado.", "erro")

        except Exception:
            logger.exception("Erro durante o cadastro.")
            flash("Não foi possível concluir o cadastro.", "erro")

    return render_template("cadastro.html")


# ============================================================
# SAIR E RECUPERAÇÃO DE SENHA
# ============================================================

@app.route("/sair")
def sair():
    session.clear()
    flash("Você saiu do sistema.", "sucesso")
    return redirect(url_for("login"))


@app.route("/esqueci-senha")
def esqueci_senha():
    flash(
        "A recuperação de senha ainda não está configurada.",
        "aviso"
    )
    return redirect(url_for("login"))


# ============================================================
# DASHBOARD
# ============================================================

@app.route("/dashboard")
@exigir_login()
def dashboard():
    return render_template(
        "index.html",
        nome=session.get("nome", "Usuário"),
        email=session.get("email", ""),
        perfil=session.get("perfil", "admin")
    )


@app.route("/api/me")
@exigir_login()
def api_me():
    return jsonify({
        "sucesso": True,
        "usuario": usuario_atual()
    })


@app.route("/api/dashboard")
@exigir_login()
def api_dashboard():

    eid = empresa_id()

    with conectar_banco() as conn:

        clientes = conn.execute("""
            SELECT COUNT(*) AS total
            FROM clientes
            WHERE empresa_id = ?
        """, (eid,)).fetchone()["total"]

        produtos = conn.execute("""
            SELECT COUNT(*) AS total
            FROM produtos
            WHERE empresa_id = ?
        """, (eid,)).fetchone()["total"]

        estoque_baixo = conn.execute("""
            SELECT COUNT(*) AS total
            FROM produtos
            WHERE empresa_id = ?
              AND quantidade <= estoque_minimo
        """, (eid,)).fetchone()["total"]

        vendas = conn.execute("""
            SELECT COALESCE(SUM(total), 0) AS total
            FROM pedidos
            WHERE empresa_id = ?
              AND LOWER(status) != 'cancelado'
        """, (eid,)).fetchone()["total"]

        despesas = conn.execute("""
            SELECT COALESCE(SUM(valor), 0) AS total
            FROM despesas
            WHERE empresa_id = ?
        """, (eid,)).fetchone()["total"]

        pedidos = conn.execute("""
            SELECT *
            FROM pedidos
            WHERE empresa_id = ?
            ORDER BY id DESC
            LIMIT 10
        """, (eid,)).fetchall()

    return jsonify({
        "sucesso": True,
        "indicadores": {
            "clientes": clientes,
            "produtos": produtos,
            "estoque_baixo": estoque_baixo,
            "vendas": vendas,
            "despesas": despesas,
            "saldo": vendas - despesas
        },
        "pedidos_recentes": [dict(p) for p in pedidos]
    })


# ============================================================
# CLIENTES
# ============================================================

@app.route("/api/clientes", methods=["GET", "POST"])
@exigir_login()
def api_clientes():

    eid = empresa_id()

    if request.method == "GET":
        with conectar_banco() as conn:
            registros = conn.execute("""
                SELECT *
                FROM clientes
                WHERE empresa_id = ?
                ORDER BY id DESC
            """, (eid,)).fetchall()

        return jsonify([dict(c) for c in registros])

    dados = obter_json()
    nome = str(dados.get("nome", "")).strip()

    if not nome:
        return resposta_erro("Informe o nome do cliente.")

    with conectar_banco() as conn:
        cursor = conn.execute("""
            INSERT INTO clientes (
                empresa_id, nome, email, telefone,
                endereco, observacoes
            )
            VALUES (?, ?, ?, ?, ?, ?)
        """, (
            eid,
            nome,
            dados.get("email"),
            dados.get("telefone"),
            dados.get("endereco"),
            dados.get("observacoes")
        ))

        novo_id = cursor.lastrowid

    return jsonify({
        "sucesso": True,
        "id": novo_id,
        "mensagem": "Cliente cadastrado."
    }), 201


@app.route("/api/clientes/<int:id>", methods=["PUT", "DELETE"])
@exigir_login()
def api_cliente_individual(id):

    eid = empresa_id()

    with conectar_banco() as conn:

        cliente = conn.execute("""
            SELECT *
            FROM clientes
            WHERE id = ? AND empresa_id = ?
        """, (id, eid)).fetchone()

        if not cliente:
            return resposta_erro("Cliente não encontrado.", 404)

        if request.method == "DELETE":
            conn.execute("""
                DELETE FROM clientes
                WHERE id = ? AND empresa_id = ?
            """, (id, eid))

            return jsonify({
                "sucesso": True,
                "mensagem": "Cliente removido."
            })

        dados = obter_json()
        nome = str(dados.get("nome", "")).strip()

        if not nome:
            return resposta_erro("Informe o nome do cliente.")

        conn.execute("""
            UPDATE clientes
            SET nome = ?,
                email = ?,
                telefone = ?,
                endereco = ?,
                observacoes = ?
            WHERE id = ? AND empresa_id = ?
        """, (
            nome,
            dados.get("email"),
            dados.get("telefone"),
            dados.get("endereco"),
            dados.get("observacoes"),
            id,
            eid
        ))

    return jsonify({
        "sucesso": True,
        "mensagem": "Cliente atualizado."
    })


# ============================================================
# PRODUTOS
# ============================================================

@app.route("/api/produtos", methods=["GET", "POST"])
@exigir_login()
def api_produtos():

    eid = empresa_id()

    if request.method == "GET":
        with conectar_banco() as conn:
            registros = conn.execute("""
                SELECT *
                FROM produtos
                WHERE empresa_id = ?
                ORDER BY id DESC
            """, (eid,)).fetchall()

        return jsonify([dict(p) for p in registros])

    dados = obter_json()
    nome = str(dados.get("nome", "")).strip()

    if not nome:
        return resposta_erro("Informe o nome do produto.")

    quantidade = valor_decimal(dados.get("quantidade"))
    custo = valor_decimal(dados.get("custo"))
    preco = valor_decimal(dados.get("preco"))
    estoque_minimo = valor_decimal(dados.get("estoque_minimo"))

    if min(quantidade, custo, preco, estoque_minimo) < 0:
        return resposta_erro("Os valores não podem ser negativos.")

    with conectar_banco() as conn:
        cursor = conn.execute("""
            INSERT INTO produtos (
                empresa_id, nome, descricao, categoria,
                quantidade, custo, preco, estoque_minimo
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            eid,
            nome,
            dados.get("descricao"),
            dados.get("categoria"),
            quantidade,
            custo,
            preco,
            estoque_minimo
        ))

        novo_id = cursor.lastrowid

    return jsonify({
        "sucesso": True,
        "id": novo_id,
        "mensagem": "Produto cadastrado."
    }), 201


@app.route("/api/produtos/<int:id>", methods=["PUT", "DELETE"])
@exigir_login()
def api_produto_individual(id):

    eid = empresa_id()

    with conectar_banco() as conn:

        produto = conn.execute("""
            SELECT *
            FROM produtos
            WHERE id = ? AND empresa_id = ?
        """, (id, eid)).fetchone()

        if not produto:
            return resposta_erro("Produto não encontrado.", 404)

        if request.method == "DELETE":
            conn.execute("""
                DELETE FROM produtos
                WHERE id = ? AND empresa_id = ?
            """, (id, eid))

            return jsonify({
                "sucesso": True,
                "mensagem": "Produto removido."
            })

        dados = obter_json()
        nome = str(dados.get("nome", "")).strip()

        if not nome:
            return resposta_erro("Informe o nome do produto.")

        quantidade = valor_decimal(
            dados.get("quantidade"), produto["quantidade"]
        )
        custo = valor_decimal(dados.get("custo"), produto["custo"])
        preco = valor_decimal(dados.get("preco"), produto["preco"])
        estoque_minimo = valor_decimal(
            dados.get("estoque_minimo"),
            produto["estoque_minimo"]
        )

        if min(quantidade, custo, preco, estoque_minimo) < 0:
            return resposta_erro("Os valores não podem ser negativos.")

        conn.execute("""
            UPDATE produtos
            SET nome = ?,
                descricao = ?,
                categoria = ?,
                quantidade = ?,
                custo = ?,
                preco = ?,
                estoque_minimo = ?
            WHERE id = ? AND empresa_id = ?
        """, (
            nome,
            dados.get("descricao", produto["descricao"]),
            dados.get("categoria", produto["categoria"]),
            quantidade,
            custo,
            preco,
            estoque_minimo,
            id,
            eid
        ))

    return jsonify({
        "sucesso": True,
        "mensagem": "Produto atualizado."
    })


# ============================================================
# PEDIDOS E VENDAS
# ============================================================

@app.route("/api/pedidos", methods=["GET", "POST"])
@exigir_login()
def api_pedidos():

    eid = empresa_id()

    if request.method == "GET":
        with conectar_banco() as conn:
            registros = conn.execute("""
                SELECT *
                FROM pedidos
                WHERE empresa_id = ?
                ORDER BY id DESC
            """, (eid,)).fetchall()

        return jsonify([dict(p) for p in registros])

    dados = obter_json()

    produto_id = dados.get("produto_id")
    cliente_id = dados.get("cliente_id")
    nome_produto = str(dados.get("produto", "")).strip()
    quantidade = valor_decimal(dados.get("quantidade"), 1)

    if quantidade <= 0:
        return resposta_erro("A quantidade precisa ser maior que zero.")

    with conectar_banco() as conn:

        produto = None

        if produto_id:
            produto = conn.execute("""
                SELECT *
                FROM produtos
                WHERE id = ? AND empresa_id = ?
            """, (produto_id, eid)).fetchone()

        elif nome_produto:
            produto = conn.execute("""
                SELECT *
                FROM produtos
                WHERE LOWER(nome) = LOWER(?)
                  AND empresa_id = ?
                LIMIT 1
            """, (nome_produto, eid)).fetchone()

        if not produto:
            return resposta_erro("Produto não encontrado.", 404)

        if produto["quantidade"] < quantidade:
            return resposta_erro("Estoque insuficiente.")

        if cliente_id:
            cliente = conn.execute("""
                SELECT id
                FROM clientes
                WHERE id = ? AND empresa_id = ?
            """, (cliente_id, eid)).fetchone()

            if not cliente:
                return resposta_erro("Cliente não encontrado.", 404)

        valor_unitario = valor_decimal(
            dados.get("valor_unitario"),
            produto["preco"]
        )

        if valor_unitario < 0:
            return resposta_erro("Valor unitário inválido.")

        total = quantidade * valor_unitario

        conn.execute("""
            INSERT INTO pedidos (
                empresa_id, cliente_id, produto_id, produto,
                quantidade, valor_unitario, total, status
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, 'concluido')
        """, (
            eid,
            cliente_id,
            produto["id"],
            produto["nome"],
            quantidade,
            valor_unitario,
            total
        ))

        conn.execute("""
            UPDATE produtos
            SET quantidade = quantidade - ?
            WHERE id = ? AND empresa_id = ?
        """, (quantidade, produto["id"], eid))

    return jsonify({
        "sucesso": True,
        "mensagem": "Venda registrada.",
        "total": total
    }), 201


@app.route("/api/pedidos/<int:id>", methods=["DELETE"])
@exigir_login()
def api_pedido_individual(id):

    eid = empresa_id()

    with conectar_banco() as conn:

        pedido = conn.execute("""
            SELECT *
            FROM pedidos
            WHERE id = ? AND empresa_id = ?
        """, (id, eid)).fetchone()

        if not pedido:
            return resposta_erro("Pedido não encontrado.", 404)

        if pedido["produto_id"]:
            conn.execute("""
                UPDATE produtos
                SET quantidade = quantidade + ?
                WHERE id = ? AND empresa_id = ?
            """, (
                pedido["quantidade"],
                pedido["produto_id"],
                eid
            ))

        conn.execute("""
            DELETE FROM pedidos
            WHERE id = ? AND empresa_id = ?
        """, (id, eid))

    return jsonify({
        "sucesso": True,
        "mensagem": "Pedido removido e estoque restaurado."
    })


# ============================================================
# DESPESAS
# ============================================================

@app.route("/api/despesas", methods=["GET", "POST"])
@exigir_login()
def api_despesas():

    eid = empresa_id()

    if request.method == "GET":
        with conectar_banco() as conn:
            registros = conn.execute("""
                SELECT *
                FROM despesas
                WHERE empresa_id = ?
                ORDER BY id DESC
            """, (eid,)).fetchall()

        return jsonify([dict(d) for d in registros])

    dados = obter_json()
    descricao = str(dados.get("descricao", "")).strip()
    valor = valor_decimal(dados.get("valor"))

    if not descricao:
        return resposta_erro("Informe a descrição da despesa.")

    if valor <= 0:
        return resposta_erro("Informe um valor maior que zero.")

    data = dados.get("data") or datetime.now().strftime("%Y-%m-%d")

    with conectar_banco() as conn:
        cursor = conn.execute("""
            INSERT INTO despesas (
                empresa_id, descricao, categoria, valor, data
            )
            VALUES (?, ?, ?, ?, ?)
        """, (
            eid,
            descricao,
            dados.get("categoria"),
            valor,
            data
        ))

        novo_id = cursor.lastrowid

    return jsonify({
        "sucesso": True,
        "id": novo_id,
        "mensagem": "Despesa registrada."
    }), 201


@app.route("/api/despesas/<int:id>", methods=["PUT", "DELETE"])
@exigir_login()
def api_despesa_individual(id):

    eid = empresa_id()

    with conectar_banco() as conn:

        despesa = conn.execute("""
            SELECT *
            FROM despesas
            WHERE id = ? AND empresa_id = ?
        """, (id, eid)).fetchone()

        if not despesa:
            return resposta_erro("Despesa não encontrada.", 404)

        if request.method == "DELETE":
            conn.execute("""
                DELETE FROM despesas
                WHERE id = ? AND empresa_id = ?
            """, (id, eid))

            return jsonify({
                "sucesso": True,
                "mensagem": "Despesa removida."
            })

        dados = obter_json()

        descricao = str(
            dados.get("descricao", despesa["descricao"])
        ).strip()

        valor = valor_decimal(
            dados.get("valor"),
            despesa["valor"]
        )

        if not descricao or valor <= 0:
            return resposta_erro("Descrição ou valor inválido.")

        conn.execute("""
            UPDATE despesas
            SET descricao = ?,
                categoria = ?,
                valor = ?,
                data = ?
            WHERE id = ? AND empresa_id = ?
        """, (
            descricao,
            dados.get("categoria", despesa["categoria"]),
            valor,
            dados.get("data", despesa["data"]),
            id,
            eid
        ))

    return jsonify({
        "sucesso": True,
        "mensagem": "Despesa atualizada."
    })


# ============================================================
# PROFESSOR IA / HISTÓRICO DE CONVERSAS
# ============================================================

@app.route("/api/conversas", methods=["GET", "POST"])
@exigir_login()
def api_conversas():

    eid = empresa_id()
    uid = session.get("usuario_id")

    if request.method == "GET":
        with conectar_banco() as conn:
            registros = conn.execute("""
                SELECT *
                FROM conversas
                WHERE empresa_id = ?
                  AND usuario_id = ?
                ORDER BY id DESC
            """, (eid, uid)).fetchall()

        return jsonify([dict(c) for c in registros])

    dados = obter_json()
    pergunta = str(dados.get("pergunta", "")).strip()
    resposta = str(dados.get("resposta", "")).strip()

    if not pergunta:
        return resposta_erro("Informe sua pergunta.")

    with conectar_banco() as conn:
        cursor = conn.execute("""
            INSERT INTO conversas (
                empresa_id, usuario_id, pergunta, resposta
            )
            VALUES (?, ?, ?, ?)
        """, (eid, uid, pergunta, resposta))

        novo_id = cursor.lastrowid

    return jsonify({
        "sucesso": True,
        "id": novo_id,
        "mensagem": "Conversa salva."
    }), 201


# ============================================================
# TRATAMENTO DE ERROS
# ============================================================

@app.errorhandler(404)
def pagina_nao_encontrada(error):

    if request.path.startswith("/api/"):
        return resposta_erro("Recurso não encontrado.", 404)

    return "Página não encontrada.", 404


@app.errorhandler(500)
def erro_interno(error):

    logger.exception("Erro interno do servidor.")

    if request.path.startswith("/api/"):
        return resposta_erro("Erro interno do servidor.", 500)

    return "Ocorreu um erro interno. Confira o terminal do Flask.", 500


# ============================================================
# EXECUÇÃO
# ============================================================

if __name__ == "__main__":

    inicializar_banco()

    app.run(
        host="0.0.0.0",
        port=int(os.getenv("PORT", 5000)),
        debug=os.getenv("FLASK_DEBUG", "1") == "1"
    )
