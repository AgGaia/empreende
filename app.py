
import os
import re
from datetime import date, datetime
from decimal import Decimal, InvalidOperation
from functools import wraps

import psycopg
from psycopg.rows import dict_row

from flask import (
    Flask,
    render_template,
    request,
    redirect,
    url_for,
    session,
    flash,
    jsonify
)

from werkzeug.security import (
    generate_password_hash,
    check_password_hash
)

from dotenv import load_dotenv


# =====================================================
# CONFIGURAÇÕES
# =====================================================

load_dotenv()

app = Flask(__name__)

app.secret_key = os.getenv("SECRET_KEY")
DATABASE_URL = os.getenv("DATABASE_URL")

if not app.secret_key:
    raise RuntimeError("Configure SECRET_KEY nas variáveis de ambiente.")

if not DATABASE_URL:
    raise RuntimeError("Configure DATABASE_URL nas variáveis de ambiente.")

# Segurança da sessão
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.getenv("FLASK_ENV") == "production",
    PERMANENT_SESSION_LIFETIME=60 * 60 * 8
)


# =====================================================
# SERIALIZAÇÃO DE DADOS DO POSTGRESQL
# =====================================================

def serializar_json(valor):
    """
    Converte tipos do PostgreSQL para formatos
    compatíveis com respostas JSON.
    """

    if isinstance(valor, Decimal):
        return float(valor)

    if isinstance(valor, (datetime, date)):
        return valor.isoformat()

    raise TypeError(
        f"Tipo não serializável em JSON: {type(valor).__name__}"
    )


app.json.default = serializar_json


# =====================================================
# CONEXÃO COM SUPABASE POSTGRESQL
# =====================================================

def conectar_banco():
    return psycopg.connect(
        DATABASE_URL,
        row_factory=dict_row,
        connect_timeout=15
    )


def executar_sql(sql, parametros=(), retornar=False):
    """
    Executa comandos SQL no PostgreSQL.

    Quando retornar=True, devolve os registros encontrados.
    """

    with conectar_banco() as conexao:
        with conexao.cursor() as cursor:

            cursor.execute(sql, parametros)

            if retornar:
                return cursor.fetchall()

            return cursor.rowcount


# =====================================================
# AUTENTICAÇÃO
# =====================================================

def login_obrigatorio(funcao):

    @wraps(funcao)
    def wrapper(*args, **kwargs):

        if "usuario_id" not in session:
            return redirect(url_for("login"))

        return funcao(*args, **kwargs)

    return wrapper


def api_login_obrigatorio(funcao):

    @wraps(funcao)
    def wrapper(*args, **kwargs):

        if "usuario_id" not in session:
            return jsonify({
                "erro": "Autenticação necessária."
            }), 401

        return funcao(*args, **kwargs)

    return wrapper


# =====================================================
# VALIDAÇÃO DE CNPJ
# =====================================================

def validar_cnpj(valor):

    cnpj = re.sub(r"\D", "", valor or "")

    if len(cnpj) != 14:
        return False

    if len(set(cnpj)) == 1:
        return False

    def calcular_digito(base, pesos):

        soma = sum(
            int(numero) * peso
            for numero, peso in zip(base, pesos)
        )

        resto = soma % 11

        return "0" if resto < 2 else str(11 - resto)

    primeiro = calcular_digito(
        cnpj[:12],
        [5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2]
    )

    segundo = calcular_digito(
        cnpj[:12] + primeiro,
        [6, 5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2]
    )

    return cnpj == cnpj[:12] + primeiro + segundo


# =====================================================
# CONVERSÃO DE VALORES NUMÉRICOS
# =====================================================

def converter_decimal(valor):

    try:

        numero = Decimal(str(valor).replace(",", "."))

        if not numero.is_finite() or numero < 0:
            raise ValueError

        return numero

    except (InvalidOperation, ValueError, TypeError):
        raise ValueError("Informe um valor numérico válido.")


# =====================================================
# LOGIN
# =====================================================

@app.route("/", methods=["GET", "POST"])
def login():

    if "usuario_id" in session:
        return redirect(url_for("dashboard"))

    if request.method == "POST":

        email = request.form.get(
            "email", ""
        ).strip().lower()

        senha = request.form.get("senha", "")

        if not email or not senha:
            return render_template(
                "login.html",
                erro="Informe seu e-mail e sua senha."
            )

        usuarios = executar_sql(
            """
            SELECT
                id,
                empresa_id,
                nome,
                email,
                senha_hash,
                perfil
            FROM usuarios
            WHERE LOWER(email) = %s
              AND ativo = TRUE
            LIMIT 1
            """,
            (email,),
            retornar=True
        )

        if usuarios and check_password_hash(
            usuarios[0]["senha_hash"],
            senha
        ):

            usuario = usuarios[0]

            session.clear()

            session["usuario_id"] = usuario["id"]
            session["empresa_id"] = usuario["empresa_id"]
            session["usuario"] = usuario["email"]
            session["nome"] = usuario["nome"]
            session["perfil"] = usuario["perfil"]

            session.permanent = True

            return redirect(url_for("dashboard"))

        return render_template(
            "login.html",
            erro="E-mail ou senha incorretos!"
        )

    return render_template("login.html")


# =====================================================
# RECUPERAÇÃO DE SENHA
# =====================================================

@app.route("/esqueci-senha", methods=["GET", "POST"])
def esqueci_senha():

    flash(
        "A recuperação automática de senha ainda não está "
        "disponível. Entre em contato com o administrador.",
        "info"
    )

    return redirect(url_for("login"))


# =====================================================
# CADASTRO DE EMPRESA E ADMINISTRADOR
# =====================================================

@app.route("/cadastro", methods=["GET", "POST"])
def cadastro():

    if request.method == "POST":

        dados = request.form

        razao_social = dados.get(
            "razao_social", ""
        ).strip()

        nome_fantasia = dados.get(
            "nome_fantasia", ""
        ).strip()

        cnpj = re.sub(
            r"\D", "", dados.get("cnpj", "")
        )

        cidade = dados.get("cidade", "").strip()

        estado = dados.get(
            "estado", ""
        ).strip().upper()

        nome = dados.get("nome", "").strip()

        email = dados.get(
            "email", ""
        ).strip().lower()

        senha = dados.get("senha", "")

        confirmar = dados.get("confirmar_senha", "")

        aceitou = dados.get("aceitou_termos") == "1"

        if not razao_social or not nome or not email:

            return render_template(
                "cadastro.html",
                erro="Preencha os campos obrigatórios."
            )

        if not validar_cnpj(cnpj):

            return render_template(
                "cadastro.html",
                erro="CNPJ inválido."
            )

        if len(senha) < 8:

            return render_template(
                "cadastro.html",
                erro="A senha precisa ter pelo menos 8 caracteres."
            )

        if senha != confirmar:

            return render_template(
                "cadastro.html",
                erro="As senhas não conferem."
            )

        if not aceitou:

            return render_template(
                "cadastro.html",
                erro="É necessário aceitar os termos."
            )

        try:

            senha_hash = generate_password_hash(senha)

            with conectar_banco() as conexao:

                with conexao.cursor() as cursor:

                    # Cria a empresa
                    cursor.execute(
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
                    )

                    empresa_id = cursor.fetchone()["id"]

                    # Cria o administrador da empresa
                    cursor.execute(
                        """
                        INSERT INTO usuarios (
                            empresa_id,
                            nome,
                            email,
                            senha_hash,
                            perfil,
                            aceitou_termos
                        )
                        VALUES (%s, %s, %s, %s, %s, %s)
                        """,
                        (
                            empresa_id,
                            nome,
                            email,
                            senha_hash,
                            "admin",
                            True
                        )
                    )

            flash(
                "Empresa cadastrada com sucesso! Faça login.",
                "success"
            )

            return redirect(url_for("login"))

        except psycopg.errors.UniqueViolation:

            return render_template(
                "cadastro.html",
                erro="Este CNPJ ou e-mail já está cadastrado."
            )

        except psycopg.Error:

            app.logger.exception("Erro no cadastro")

            return render_template(
                "cadastro.html",
                erro="Não foi possível concluir o cadastro."
            )

    return render_template("cadastro.html")


# =====================================================
# DASHBOARD
# =====================================================

@app.route("/dashboard")
@login_obrigatorio
def dashboard():

    return render_template("index.html")


# =====================================================
# API - CLIENTES
# =====================================================

@app.route("/api/clientes", methods=["GET", "POST"])
@api_login_obrigatorio
def api_clientes():

    empresa_id = session["empresa_id"]

    if request.method == "GET":

        clientes = executar_sql(
            """
            SELECT
                id,
                nome,
                telefone,
                cidade,
                criado_em
            FROM clientes
            WHERE empresa_id = %s
            ORDER BY id DESC
            """,
            (empresa_id,),
            retornar=True
        )

        return jsonify(clientes)

    dados = request.get_json(silent=True) or {}

    if not isinstance(dados, dict):
        return jsonify({
            "erro": "Dados inválidos."
        }), 400

    nome = dados.get("nome", "").strip()

    if not nome:
        return jsonify({
            "erro": "Nome obrigatório."
        }), 400

    resultado = executar_sql(
        """
        INSERT INTO clientes (
            empresa_id,
            nome,
            telefone,
            cidade
        )
        VALUES (%s, %s, %s, %s)
        RETURNING id, nome, telefone, cidade
        """,
        (
            empresa_id,
            nome,
            dados.get("telefone"),
            dados.get("cidade")
        ),
        retornar=True
    )

    return jsonify(resultado[0]), 201


# =====================================================
# API - PRODUTOS
# =====================================================

@app.route("/api/produtos", methods=["GET", "POST"])
@api_login_obrigatorio
def api_produtos():

    empresa_id = session["empresa_id"]

    if request.method == "GET":

        produtos = executar_sql(
            """
            SELECT
                id,
                nome,
                custo,
                preco,
                estoque
            FROM produtos
            WHERE empresa_id = %s
            ORDER BY id DESC
            """,
            (empresa_id,),
            retornar=True
        )

        return jsonify(produtos)

    dados = request.get_json(silent=True) or {}

    if not isinstance(dados, dict):
        return jsonify({
            "erro": "Dados inválidos."
        }), 400

    nome = dados.get("nome", "").strip()

    if not nome:
        return jsonify({
            "erro": "Nome obrigatório."
        }), 400

    try:

        custo = converter_decimal(
            dados.get("custo", 0)
        )

        preco = converter_decimal(
            dados.get("preco", 0)
        )

        estoque = converter_decimal(
            dados.get("estoque", 0)
        )

    except ValueError as erro:

        return jsonify({
            "erro": str(erro)
        }), 400

    resultado = executar_sql(
        """
        INSERT INTO produtos (
            empresa_id,
            nome,
            custo,
            preco,
            estoque
        )
        VALUES (%s, %s, %s, %s, %s)
        RETURNING id, nome, custo, preco, estoque
        """,
        (
            empresa_id,
            nome,
            custo,
            preco,
            estoque
        ),
        retornar=True
    )

    return jsonify(resultado[0]), 201


# =====================================================
# API - PEDIDOS
# =====================================================

@app.route("/api/pedidos", methods=["GET", "POST"])
@api_login_obrigatorio
def api_pedidos():

    empresa_id = session["empresa_id"]

    if request.method == "GET":

        pedidos = executar_sql(
            """
            SELECT
                id,
                cliente,
                produto,
                valor,
                status,
                criado_em
            FROM pedidos
            WHERE empresa_id = %s
            ORDER BY id DESC
            """,
            (empresa_id,),
            retornar=True
        )

        return jsonify(pedidos)

    dados = request.get_json(silent=True) or {}

    if not isinstance(dados, dict):
        return jsonify({
            "erro": "Dados inválidos."
        }), 400

    cliente = dados.get("cliente", "").strip()

    produto = dados.get("produto", "").strip()

    if not cliente or not produto:

        return jsonify({
            "erro": "Cliente e produto são obrigatórios."
        }), 400

    try:

        valor = converter_decimal(
            dados.get("valor")
        )

    except ValueError as erro:

        return jsonify({
            "erro": str(erro)
        }), 400

    resultado = executar_sql(
        """
        INSERT INTO pedidos (
            empresa_id,
            cliente,
            produto,
            valor
        )
        VALUES (%s, %s, %s, %s)
        RETURNING id, cliente, produto, valor, status
        """,
        (
            empresa_id,
            cliente,
            produto,
            valor
        ),
        retornar=True
    )

    return jsonify(resultado[0]), 201


# =====================================================
# API - RESUMO DO DASHBOARD
# =====================================================

@app.route("/api/dashboard")
@api_login_obrigatorio
def api_dashboard():

    empresa_id = session["empresa_id"]

    resumo = executar_sql(
        """
        SELECT

            (
                SELECT COUNT(*)
                FROM clientes
                WHERE empresa_id = %s
            ) AS total_clientes,

            (
                SELECT COUNT(*)
                FROM produtos
                WHERE empresa_id = %s
            ) AS total_produtos,

            (
                SELECT COUNT(*)
                FROM pedidos
                WHERE empresa_id = %s
            ) AS total_pedidos,

            (
                SELECT COALESCE(SUM(valor), 0)
                FROM pedidos
                WHERE empresa_id = %s
            ) AS total_vendas
        """,
        (
            empresa_id,
            empresa_id,
            empresa_id,
            empresa_id
        ),
        retornar=True
    )

    return jsonify(resumo[0])


# =====================================================
# SAIR
# =====================================================

@app.route("/sair")
def sair():

    session.clear()

    return redirect(url_for("login"))


# =====================================================
# TRATAMENTO DE ERROS
# =====================================================

@app.errorhandler(500)
def erro_interno(erro):

    app.logger.exception(
        "Erro interno da aplicação",
        exc_info=erro
    )

    return jsonify({
        "erro": "Ocorreu um erro interno na aplicação."
    }), 500


# =====================================================
# EXECUÇÃO
# =====================================================

if __name__ == "__main__":

    app.run(
        host="0.0.0.0",
        port=int(os.getenv("PORT", 5000)),
        debug=os.getenv("FLASK_DEBUG") == "1"
    )
