
import os
import logging
from functools import wraps
from decimal import Decimal, InvalidOperation
from datetime import date, datetime
from contextlib import contextmanager

import psycopg
from psycopg.rows import dict_row
from psycopg.errors import UniqueViolation

from flask import (
    Flask,
    render_template,
    request,
    redirect,
    url_for,
    session,
    jsonify,
    flash
)

from werkzeug.security import generate_password_hash, check_password_hash
from dotenv import load_dotenv


# ==========================================================
# CONFIGURAÇÕES
# ==========================================================

load_dotenv()

app = Flask(
    __name__,
    template_folder="templates",
    static_folder="static"
)

app.secret_key = os.getenv("SECRET_KEY", "chave-temporaria-desenvolvimento")

app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=bool(os.getenv("RENDER")),
    PERMANENT_SESSION_LIFETIME=60 * 60 * 8
)

DATABASE_URL = os.getenv("DATABASE_URL")

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


# ==========================================================
# CONEXÃO COM SUPABASE POSTGRESQL
# ==========================================================

@contextmanager
def conectar_banco():
    if not DATABASE_URL:
        raise RuntimeError("DATABASE_URL não foi configurada.")

    conexao = psycopg.connect(
        DATABASE_URL,
        row_factory=dict_row,
        connect_timeout=15
    )

    try:
        yield conexao
        conexao.commit()

    except Exception:
        conexao.rollback()
        raise

    finally:
        conexao.close()


# ==========================================================
# UTILITÁRIOS
# ==========================================================

def resposta_erro(mensagem, status=400):
    return jsonify({
        "sucesso": False,
        "mensagem": mensagem
    }), status


def converter_decimal(valor, campo="valor"):
    try:
        numero = Decimal(str(valor).replace(",", "."))

        if not numero.is_finite():
            raise ValueError

        if numero < 0:
            raise ValueError

        return numero

    except (InvalidOperation, ValueError, TypeError, AttributeError):
        raise ValueError(f"Informe um valor válido para {campo}.")


def serializar(valor):
    if isinstance(valor, Decimal):
        return float(valor)

    if isinstance(valor, (datetime, date)):
        return valor.isoformat()

    if isinstance(valor, dict):
        return {k: serializar(v) for k, v in valor.items()}

    if isinstance(valor, list):
        return [serializar(v) for v in valor]

    return valor


def usuario_logado():
    return bool(session.get("usuario_id") and session.get("empresa_id"))


def exigir_login(api=False):
    def decorador(funcao):
        @wraps(funcao)
        def wrapper(*args, **kwargs):
            if not usuario_logado():
                if api:
                    return resposta_erro("Sessão expirada. Faça login novamente.", 401)

                return redirect(url_for("login"))

            return funcao(*args, **kwargs)

        return wrapper

    return decorador


def obter_empresa_id():
    return session.get("empresa_id")


def obter_json():
    dados = request.get_json(silent=True)

    if not isinstance(dados, dict):
        raise ValueError("Envie os dados em formato JSON.")

    return dados


# ==========================================================
# PÁGINAS
# ==========================================================

@app.route("/")
def inicio():
    if usuario_logado():
        return redirect(url_for("dashboard"))

    return redirect(url_for("login"))


@app.route("/login", methods=["GET", "POST"])
def login():

    if usuario_logado():
        return redirect(url_for("dashboard"))

    if request.method == "POST":

        email = request.form.get("email", "").strip().lower()
        senha = request.form.get("senha", "")

        if not email or not senha:
            flash("Preencha seu e-mail e sua senha.", "erro")
            return render_template("login.html")

        try:
            with conectar_banco() as conn:
                usuario = conn.execute(
                    """
                    SELECT
                        id,
                        empresa_id,
                        nome,
                        email,
                        senha_hash,
                        perfil,
                        ativo
                    FROM usuarios
                    WHERE email = %s
                    LIMIT 1
                    """,
                    (email,)
                ).fetchone()

            if not usuario:
                flash("E-mail ou senha incorretos.", "erro")
                return render_template("login.html")

            if not usuario["ativo"]:
                flash("Este usuário está inativo.", "erro")
                return render_template("login.html")

            if not check_password_hash(usuario["senha_hash"], senha):
                flash("E-mail ou senha incorretos.", "erro")
                return render_template("login.html")

            session.clear()

            session.permanent = True
            session["usuario_id"] = usuario["id"]
            session["empresa_id"] = usuario["empresa_id"]
            session["nome"] = usuario["nome"]
            session["email"] = usuario["email"]
            session["perfil"] = usuario["perfil"]

            return redirect(url_for("dashboard"))

        except Exception:
            logger.exception("Erro durante o login.")
            flash("Não foi possível realizar o login.", "erro")

    return render_template("login.html")


@app.route("/cadastro", methods=["GET", "POST"])
def cadastro():

    if usuario_logado():
        return redirect(url_for("dashboard"))

    if request.method == "POST":

        nome = request.form.get("nome", "").strip()
        email = request.form.get("email", "").strip().lower()
        senha = request.form.get("senha", "")
        razao_social = request.form.get("razao_social", "").strip()
        cnpj = "".join(
            caractere
            for caractere in request.form.get("cnpj", "")
            if caractere.isdigit()
        )

        nome_fantasia = request.form.get("nome_fantasia", "").strip()
        cidade = request.form.get("cidade", "").strip()
        estado = request.form.get("estado", "").strip().upper()

        aceitou_termos = request.form.get("aceitou_termos") in (
            "on", "true", "1", "sim"
        )

        if not all([nome, email, senha, razao_social, cnpj]):
            flash("Preencha os campos obrigatórios.", "erro")
            return render_template("cadastro.html")

        if len(senha) < 8:
            flash("A senha deve possuir pelo menos 8 caracteres.", "erro")
            return render_template("cadastro.html")

        if len(cnpj) != 14:
            flash("Informe um CNPJ com 14 dígitos.", "erro")
            return render_template("cadastro.html")

        if not aceitou_termos:
            flash("É necessário aceitar os termos.", "erro")
            return render_template("cadastro.html")

        senha_hash = generate_password_hash(senha)

        try:
            with conectar_banco() as conn:

                empresa = conn.execute(
                    """
                    INSERT INTO empresas (
                        razao_social,
                        nome_fantasia,
                        cnpj,
                        cidade,
                        estado
                    )
                    VALUES (%s, %s, %s, %s, %s)
                    RETURNING id
                    """,
                    (
                        razao_social,
                        nome_fantasia or None,
                        cnpj,
                        cidade or None,
                        estado or None
                    )
                ).fetchone()

                empresa_id = empresa["id"]

                conn.execute(
                    """
                    INSERT INTO usuarios (
                        empresa_id,
                        nome,
                        email,
                        senha_hash,
                        perfil,
                        ativo,
                        aceitou_termos
                    )
                    VALUES (%s, %s, %s, %s, 'admin', TRUE, TRUE)
                    """,
                    (
                        empresa_id,
                        nome,
                        email,
                        senha_hash
                    )
                )

            flash("Cadastro realizado. Faça seu login.", "sucesso")
            return redirect(url_for("login"))

        except UniqueViolation:
            flash("Este CNPJ ou e-mail já está cadastrado.", "erro")

        except Exception:
            logger.exception("Erro no cadastro.")
            flash("Não foi possível concluir o cadastro.", "erro")

    return render_template("cadastro.html")


@app.route("/esqueci-senha", methods=["GET", "POST"])
def esqueci_senha():
    return (
        "A recuperação de senha ainda não foi implementada. "
        "Entre em contato com o administrador do sistema."
    )


@app.route("/dashboard")
@exigir_login()
def dashboard():
    return render_template(
        "index.html",
        nome=session.get("nome"),
        email=session.get("email"),
        perfil=session.get("perfil")
    )


@app.route("/sair")
def sair():
    session.clear()
    return redirect(url_for("login"))


# ==========================================================
# API - DASHBOARD
# ==========================================================

@app.route("/api/dashboard", methods=["GET"])
@exigir_login(api=True)
def api_dashboard():

    empresa_id = obter_empresa_id()

    try:
        with conectar_banco() as conn:

            clientes = conn.execute(
                """
                SELECT COUNT(*) AS total
                FROM clientes
                WHERE empresa_id = %s
                """,
                (empresa_id,)
            ).fetchone()["total"]

            produtos = conn.execute(
                """
                SELECT COUNT(*) AS total
                FROM produtos
                WHERE empresa_id = %s
                """,
                (empresa_id,)
            ).fetchone()["total"]

            pedidos = conn.execute(
                """
                SELECT
                    COUNT(*) AS total,
                    COALESCE(SUM(valor), 0) AS faturamento
                FROM pedidos
                WHERE empresa_id = %s
                """,
                (empresa_id,)
            ).fetchone()

            despesas = conn.execute(
                """
                SELECT COALESCE(SUM(valor), 0) AS total
                FROM despesas
                WHERE empresa_id = %s
                """,
                (empresa_id,)
            ).fetchone()["total"]

            recentes = conn.execute(
                """
                SELECT id, cliente, produto, valor, status, data
                FROM pedidos
                WHERE empresa_id = %s
                ORDER BY criado_em DESC
                LIMIT 10
                """,
                (empresa_id,)
            ).fetchall()

            mensal = conn.execute(
                """
                SELECT
                    TO_CHAR(data, 'YYYY-MM') AS mes,
                    COALESCE(SUM(valor), 0) AS faturamento
                FROM pedidos
                WHERE empresa_id = %s
                GROUP BY TO_CHAR(data, 'YYYY-MM')
                ORDER BY mes DESC
                LIMIT 6
                """,
                (empresa_id,)
            ).fetchall()

        return jsonify(serializar({
            "sucesso": True,
            "estatisticas": {
                "clientes": clientes,
                "produtos": produtos,
                "pedidos": pedidos["total"],
                "faturamento": pedidos["faturamento"],
                "despesas": despesas,
                "saldo": pedidos["faturamento"] - despesas
            },
            "pedidos_recentes": recentes,
            "faturamento_mensal": list(reversed(mensal))
        }))

    except Exception:
        logger.exception("Erro ao carregar dashboard.")
        return resposta_erro("Erro ao carregar o dashboard.", 500)


# ==========================================================
# API - CLIENTES
# ==========================================================

@app.route("/api/clientes", methods=["GET", "POST"])
@exigir_login(api=True)
def api_clientes():

    empresa_id = obter_empresa_id()

    try:
        with conectar_banco() as conn:

            if request.method == "GET":

                registros = conn.execute(
                    """
                    SELECT id, nome, telefone, cidade, email, criado_em
                    FROM clientes
                    WHERE empresa_id = %s
                    ORDER BY criado_em DESC
                    """,
                    (empresa_id,)
                ).fetchall()

                return jsonify(serializar(registros))

            dados = obter_json()

            nome = dados.get("nome", "").strip()

            if not nome:
                return resposta_erro("Informe o nome do cliente.")

            registro = conn.execute(
                """
                INSERT INTO clientes (
                    empresa_id, nome, telefone, cidade, email
                )
                VALUES (%s, %s, %s, %s, %s)
                RETURNING id, nome, telefone, cidade, email, criado_em
                """,
                (
                    empresa_id,
                    nome,
                    dados.get("telefone"),
                    dados.get("cidade"),
                    dados.get("email")
                )
            ).fetchone()

        return jsonify(serializar(registro)), 201

    except ValueError as erro:
        return resposta_erro(str(erro))

    except Exception:
        logger.exception("Erro na API de clientes.")
        return resposta_erro("Erro ao processar clientes.", 500)


@app.route("/api/clientes/<int:registro_id>", methods=["PUT", "DELETE"])
@exigir_login(api=True)
def api_cliente_detalhe(registro_id):

    empresa_id = obter_empresa_id()

    try:
        with conectar_banco() as conn:

            if request.method == "DELETE":

                resultado = conn.execute(
                    """
                    DELETE FROM clientes
                    WHERE id = %s AND empresa_id = %s
                    """,
                    (registro_id, empresa_id)
                )

                if resultado.rowcount == 0:
                    return resposta_erro("Cliente não encontrado.", 404)

                return jsonify({"sucesso": True})

            dados = obter_json()

            resultado = conn.execute(
                """
                UPDATE clientes
                SET nome = %s,
                    telefone = %s,
                    cidade = %s,
                    email = %s
                WHERE id = %s AND empresa_id = %s
                RETURNING id, nome, telefone, cidade, email
                """,
                (
                    dados.get("nome", "").strip(),
                    dados.get("telefone"),
                    dados.get("cidade"),
                    dados.get("email"),
                    registro_id,
                    empresa_id
                )
            ).fetchone()

            if not resultado:
                return resposta_erro("Cliente não encontrado.", 404)

        return jsonify(serializar(resultado))

    except Exception:
        logger.exception("Erro ao atualizar cliente.")
        return resposta_erro("Erro ao atualizar cliente.", 500)


# ==========================================================
# API - PRODUTOS
# ==========================================================

@app.route("/api/produtos", methods=["GET", "POST"])
@exigir_login(api=True)
def api_produtos():

    empresa_id = obter_empresa_id()

    try:
        with conectar_banco() as conn:

            if request.method == "GET":

                registros = conn.execute(
                    """
                    SELECT
                        id,
                        nome,
                        custo,
                        preco,
                        estoque,
                        criado_em
                    FROM produtos
                    WHERE empresa_id = %s
                    ORDER BY criado_em DESC
                    """,
                    (empresa_id,)
                ).fetchall()

                return jsonify(serializar(registros))

            dados = obter_json()

            nome = dados.get("nome", "").strip()

            if not nome:
                return resposta_erro("Informe o nome do produto.")

            custo = converter_decimal(dados.get("custo", 0), "custo")
            preco = converter_decimal(dados.get("preco", 0), "preço")
            estoque = converter_decimal(
                dados.get("quantidade", dados.get("estoque", 0)),
                "estoque"
            )

            registro = conn.execute(
                """
                INSERT INTO produtos (
                    empresa_id, nome, custo, preco, estoque
                )
                VALUES (%s, %s, %s, %s, %s)
                RETURNING id, nome, custo, preco, estoque, criado_em
                """,
                (
                    empresa_id,
                    nome,
                    custo,
                    preco,
                    estoque
                )
            ).fetchone()

        return jsonify(serializar(registro)), 201

    except ValueError as erro:
        return resposta_erro(str(erro))

    except Exception:
        logger.exception("Erro na API de produtos.")
        return resposta_erro("Erro ao processar produtos.", 500)


@app.route("/api/produtos/<int:registro_id>", methods=["PUT", "DELETE"])
@exigir_login(api=True)
def api_produto_detalhe(registro_id):

    empresa_id = obter_empresa_id()

    try:
        with conectar_banco() as conn:

            if request.method == "DELETE":

                resultado = conn.execute(
                    """
                    DELETE FROM produtos
                    WHERE id = %s AND empresa_id = %s
                    """,
                    (registro_id, empresa_id)
                )

                if resultado.rowcount == 0:
                    return resposta_erro("Produto não encontrado.", 404)

                return jsonify({"sucesso": True})

            dados = obter_json()

            custo = converter_decimal(dados.get("custo", 0), "custo")
            preco = converter_decimal(dados.get("preco", 0), "preço")
            estoque = converter_decimal(
                dados.get("quantidade", dados.get("estoque", 0)),
                "estoque"
            )

            resultado = conn.execute(
                """
                UPDATE produtos
                SET nome = %s,
                    custo = %s,
                    preco = %s,
                    estoque = %s
                WHERE id = %s AND empresa_id = %s
                RETURNING id, nome, custo, preco, estoque
                """,
                (
                    dados.get("nome", "").strip(),
                    custo,
                    preco,
                    estoque,
                    registro_id,
                    empresa_id
                )
            ).fetchone()

            if not resultado:
                return resposta_erro("Produto não encontrado.", 404)

        return jsonify(serializar(resultado))

    except ValueError as erro:
        return resposta_erro(str(erro))

    except Exception:
        logger.exception("Erro ao atualizar produto.")
        return resposta_erro("Erro ao atualizar produto.", 500)


# ==========================================================
# API - PEDIDOS
# ==========================================================

@app.route("/api/pedidos", methods=["GET", "POST"])
@exigir_login(api=True)
def api_pedidos():

    empresa_id = obter_empresa_id()

    try:
        with conectar_banco() as conn:

            if request.method == "GET":

                registros = conn.execute(
                    """
                    SELECT
                        id,
                        cliente,
                        produto,
                        quantidade,
                        valor,
                        status,
                        data,
                        criado_em
                    FROM pedidos
                    WHERE empresa_id = %s
                    ORDER BY criado_em DESC
                    """,
                    (empresa_id,)
                ).fetchall()

                return jsonify(serializar(registros))

            dados = obter_json()

            cliente = dados.get("cliente", "").strip()
            produto = dados.get("produto", "").strip()

            if not cliente or not produto:
                return resposta_erro("Informe o cliente e o produto.")

            quantidade = converter_decimal(
                dados.get("quantidade", 1),
                "quantidade"
            )

            if quantidade <= 0:
                return resposta_erro("A quantidade deve ser maior que zero.")

            produto_db = conn.execute(
                """
                SELECT id, nome, preco, estoque
                FROM produtos
                WHERE empresa_id = %s
                  AND LOWER(nome) = LOWER(%s)
                LIMIT 1
                FOR UPDATE
                """,
                (empresa_id, produto)
            ).fetchone()

            if not produto_db:
                return resposta_erro("Produto não encontrado.")

            if produto_db["estoque"] < quantidade:
                return resposta_erro("Estoque insuficiente.")

            valor = converter_decimal(
                dados.get("valor", produto_db["preco"] * quantidade),
                "valor"
            )

            conn.execute(
                """
                UPDATE produtos
                SET estoque = estoque - %s
                WHERE id = %s AND empresa_id = %s
                """,
                (
                    quantidade,
                    produto_db["id"],
                    empresa_id
                )
            )

            registro = conn.execute(
                """
                INSERT INTO pedidos (
                    empresa_id,
                    cliente,
                    produto,
                    quantidade,
                    valor,
                    status,
                    data
                )
                VALUES (%s, %s, %s, %s, %s, %s, CURRENT_DATE)
                RETURNING id, cliente, produto, quantidade,
                          valor, status, data, criado_em
                """,
                (
                    empresa_id,
                    cliente,
                    produto_db["nome"],
                    quantidade,
                    valor,
                    dados.get("status", "pendente")
                )
            ).fetchone()

        return jsonify(serializar(registro)), 201

    except ValueError as erro:
        return resposta_erro(str(erro))

    except Exception:
        logger.exception("Erro na API de pedidos.")
        return resposta_erro("Erro ao processar pedido.", 500)


@app.route("/api/pedidos/<int:registro_id>", methods=["DELETE"])
@exigir_login(api=True)
def api_pedido_detalhe(registro_id):

    empresa_id = obter_empresa_id()

    try:
        with conectar_banco() as conn:

            pedido = conn.execute(
                """
                SELECT id, produto, quantidade
                FROM pedidos
                WHERE id = %s AND empresa_id = %s
                FOR UPDATE
                """,
                (registro_id, empresa_id)
            ).fetchone()

            if not pedido:
                return resposta_erro("Pedido não encontrado.", 404)

            # Devolve a quantidade ao estoque ao excluir o pedido.
            conn.execute(
                """
                UPDATE produtos
                SET estoque = estoque + %s
                WHERE empresa_id = %s
                  AND LOWER(nome) = LOWER(%s)
                """,
                (
                    pedido["quantidade"],
                    empresa_id,
                    pedido["produto"]
                )
            )

            conn.execute(
                """
                DELETE FROM pedidos
                WHERE id = %s AND empresa_id = %s
                """,
                (registro_id, empresa_id)
            )

        return jsonify({"sucesso": True})

    except Exception:
        logger.exception("Erro ao excluir pedido.")
        return resposta_erro("Erro ao excluir pedido.", 500)


# ==========================================================
# API - FINANCEIRO / DESPESAS
# ==========================================================

@app.route("/api/despesas", methods=["GET", "POST"])
@exigir_login(api=True)
def api_despesas():

    empresa_id = obter_empresa_id()

    try:
        with conectar_banco() as conn:

            if request.method == "GET":

                registros = conn.execute(
                    """
                    SELECT id, descricao, categoria, valor, data, criado_em
                    FROM despesas
                    WHERE empresa_id = %s
                    ORDER BY data DESC, criado_em DESC
                    """,
                    (empresa_id,)
                ).fetchall()

                return jsonify(serializar(registros))

            dados = obter_json()

            descricao = dados.get("descricao", "").strip()

            if not descricao:
                return resposta_erro("Informe a descrição da despesa.")

            valor = converter_decimal(dados.get("valor", 0), "valor")
            data_despesa = dados.get("data") or date.today().isoformat()

            registro = conn.execute(
                """
                INSERT INTO despesas (
                    empresa_id, descricao, categoria, valor, data
                )
                VALUES (%s, %s, %s, %s, %s)
                RETURNING id, descricao, categoria, valor, data
                """,
                (
                    empresa_id,
                    descricao,
                    dados.get("categoria"),
                    valor,
                    data_despesa
                )
            ).fetchone()

        return jsonify(serializar(registro)), 201

    except ValueError as erro:
        return resposta_erro(str(erro))

    except Exception:
        logger.exception("Erro na API financeira.")
        return resposta_erro("Erro ao processar despesa.", 500)


@app.route("/api/despesas/<int:registro_id>", methods=["PUT", "DELETE"])
@exigir_login(api=True)
def api_despesa_detalhe(registro_id):

    empresa_id = obter_empresa_id()

    try:
        with conectar_banco() as conn:

            if request.method == "DELETE":

                resultado = conn.execute(
                    """
                    DELETE FROM despesas
                    WHERE id = %s AND empresa_id = %s
                    """,
                    (registro_id, empresa_id)
                )

                if resultado.rowcount == 0:
                    return resposta_erro("Despesa não encontrada.", 404)

                return jsonify({"sucesso": True})

            dados = obter_json()

            valor = converter_decimal(dados.get("valor", 0), "valor")

            resultado = conn.execute(
                """
                UPDATE despesas
                SET descricao = %s,
                    categoria = %s,
                    valor = %s,
                    data = %s
                WHERE id = %s AND empresa_id = %s
                RETURNING id, descricao, categoria, valor, data
                """,
                (
                    dados.get("descricao", "").strip(),
                    dados.get("categoria"),
                    valor,
                    dados.get("data") or date.today().isoformat(),
                    registro_id,
                    empresa_id
                )
            ).fetchone()

            if not resultado:
                return resposta_erro("Despesa não encontrada.", 404)

        return jsonify(serializar(resultado))

    except ValueError as erro:
        return resposta_erro(str(erro))

    except Exception:
        logger.exception("Erro ao atualizar despesa.")
        return resposta_erro("Erro ao atualizar despesa.", 500)


# ==========================================================
# API - PROFESSOR IA / HISTÓRICO
# ==========================================================

@app.route("/api/conversas", methods=["GET", "POST"])
@exigir_login(api=True)
def api_conversas():

    empresa_id = obter_empresa_id()
    usuario_id = session.get("usuario_id")

    try:
        with conectar_banco() as conn:

            if request.method == "GET":

                registros = conn.execute(
                    """
                    SELECT id, pergunta, resposta, criado_em
                    FROM conversas
                    WHERE empresa_id = %s
                      AND usuario_id = %s
                    ORDER BY criado_em DESC
                    LIMIT 50
                    """,
                    (empresa_id, usuario_id)
                ).fetchall()

                return jsonify(serializar(registros))

            dados = obter_json()

            pergunta = dados.get("pergunta", "").strip()
            resposta = dados.get("resposta", "").strip()

            if not pergunta:
                return resposta_erro("Digite uma pergunta.")

            registro = conn.execute(
                """
                INSERT INTO conversas (
                    empresa_id, usuario_id, pergunta, resposta
                )
                VALUES (%s, %s, %s, %s)
                RETURNING id, pergunta, resposta, criado_em
                """,
                (
                    empresa_id,
                    usuario_id,
                    pergunta,
                    resposta
                )
            ).fetchone()

        return jsonify(serializar(registro)), 201

    except Exception:
        logger.exception("Erro ao salvar conversa.")
        return resposta_erro("Erro ao salvar conversa.", 500)


# ==========================================================
# API - USUÁRIO LOGADO
# ==========================================================

@app.route("/api/me", methods=["GET"])
@exigir_login(api=True)
def api_me():

    return jsonify({
        "id": session.get("usuario_id"),
        "empresa_id": session.get("empresa_id"),
        "nome": session.get("nome"),
        "email": session.get("email"),
        "perfil": session.get("perfil")
    })


# ==========================================================
# TRATAMENTO DE ERROS
# ==========================================================

@app.errorhandler(404)
def pagina_nao_encontrada(erro):

    if request.path.startswith("/api/"):
        return resposta_erro("Recurso não encontrado.", 404)

    return "Página não encontrada.", 404


@app.errorhandler(500)
def erro_interno(erro):

    logger.exception("Erro interno do servidor.")

    if request.path.startswith("/api/"):
        return resposta_erro("Erro interno do servidor.", 500)

    return "Ocorreu um erro interno. Tente novamente.", 500


# ==========================================================
# EXECUÇÃO LOCAL
# ==========================================================

if __name__ == "__main__":
    app.run(
        host="0.0.0.0",
        port=int(os.getenv("PORT", 5000)),
        debug=os.getenv("FLASK_DEBUG") == "1"
    )
