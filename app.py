
import os
import logging
import re

from functools import wraps
from decimal import Decimal, InvalidOperation
from contextlib import contextmanager
from urllib.parse import urlparse

import psycopg2
from psycopg2.extras import RealDictCursor

from flask import (
    Flask,
    render_template,
    request,
    redirect,
    url_for,
    session,
    jsonify,
    flash,
    g
)

from werkzeug.security import (
    generate_password_hash,
    check_password_hash
)

from dotenv import load_dotenv


# ============================================================
# CONFIGURAÇÕES
# ============================================================

# Carrega o .env local.
# No Render, as variáveis configuradas no painel têm prioridade.
load_dotenv()

app = Flask(__name__)

app.config["SECRET_KEY"] = (
    os.getenv("SECRET_KEY")
    or os.getenv("FLASK_SECRET_KEY")
)

if not app.config["SECRET_KEY"]:
    raise RuntimeError(
        "Configure SECRET_KEY nas variáveis de ambiente."
    )

app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

app.config["SESSION_COOKIE_SECURE"] = (
    os.getenv("COOKIE_SECURE", "true").lower() == "true"
)

app.config["PERMANENT_SESSION_LIFETIME"] = 60 * 60 * 8

logging.basicConfig(level=logging.INFO)

logger = logging.getLogger(__name__)

# Lê a conexão do ambiente.
DATABASE_URL = os.getenv("DATABASE_URL")


# ============================================================
# DIAGNÓSTICO SEGURO DA CONEXÃO
# ============================================================

if DATABASE_URL:

    try:
        conexao_info = urlparse(DATABASE_URL)

        logger.info("===================================")
        logger.info("CONFIGURAÇÃO DO BANCO DE DADOS")
        logger.info("Usuário: %s", conexao_info.username)
        logger.info("Host: %s", conexao_info.hostname)
        logger.info("Porta: %s", conexao_info.port)
        logger.info("Banco: %s", conexao_info.path)
        logger.info("===================================")

    except Exception:
        logger.exception(
            "Não foi possível analisar DATABASE_URL."
        )

else:

    logger.error(
        "DATABASE_URL NÃO CONFIGURADA NO AMBIENTE."
    )


# ============================================================
# CONEXÃO POSTGRESQL / SUPABASE
# ============================================================

def conectar_banco():

    if not DATABASE_URL:
        raise RuntimeError(
            "DATABASE_URL não configurada."
        )

    return psycopg2.connect(
        DATABASE_URL,
        sslmode="require",
        cursor_factory=RealDictCursor,
        connect_timeout=15
    )


def get_db():

    if "db" not in g:
        g.db = conectar_banco()

    return g.db


@app.teardown_appcontext
def fechar_conexao(exception=None):

    db = g.pop("db", None)

    if db is not None:

        try:
            if db.closed == 0:
                db.rollback()

        except Exception:
            logger.exception(
                "Erro ao finalizar conexão."
            )

        finally:
            db.close()


@app.after_request
def finalizar_transacao(response):

    db = g.get("db")

    if db is not None and db.closed == 0:

        try:

            if response.status_code < 400:
                db.commit()
            else:
                db.rollback()

        except Exception:

            db.rollback()

            logger.exception(
                "Erro ao confirmar transação."
            )

            response = app.make_response(
                (
                    "Erro ao confirmar operação no banco de dados.",
                    500
                )
            )

    return response


@contextmanager
def transaction():

    db = get_db()

    try:

        with db:

            configurar_empresa_no_banco(db)

            yield db

    except Exception:

        db.rollback()
        raise


# ============================================================
# ISOLAMENTO POR EMPRESA / RLS
# ============================================================

def configurar_empresa_no_banco(db=None):

    empresa_id = session.get("empresa_id")

    if not empresa_id:
        return

    conexao = db or get_db()

    with conexao.cursor() as cursor:

        cursor.execute(
            """
            SELECT set_config(
                'app.empresa_id',
                %s,
                true
            )
            """,
            (str(empresa_id),)
        )


def executar(
    sql,
    parametros=None,
    fetchone=False,
    fetchall=False
):

    db = get_db()

    configurar_empresa_no_banco(db)

    with db.cursor() as cursor:

        cursor.execute(
            sql,
            parametros or ()
        )

        if fetchone:
            return cursor.fetchone()

        if fetchall:
            return cursor.fetchall()

        return None


# ============================================================
# AUTENTICAÇÃO
# ============================================================

def login_required(func):

    @wraps(func)
    def wrapper(*args, **kwargs):

        if not session.get("usuario_id"):

            if request.path.startswith("/api/"):
                return jsonify({
                    "erro": "Não autenticado."
                }), 401

            return redirect(url_for("login"))

        if not session.get("empresa_id"):

            session.clear()

            if request.path.startswith("/api/"):
                return jsonify({
                    "erro": "Sessão inválida."
                }), 401

            return redirect(url_for("login"))

        return func(*args, **kwargs)

    return wrapper


def admin_required(func):

    @wraps(func)
    @login_required
    def wrapper(*args, **kwargs):

        if session.get("perfil") != "admin":
            return jsonify({
                "erro": "Acesso não autorizado."
            }), 403

        return func(*args, **kwargs)

    return wrapper


# ============================================================
# UTILITÁRIOS
# ============================================================

def resposta_erro(mensagem, status=400):

    return jsonify({
        "erro": mensagem
    }), status


def numero(valor, padrao=0):

    try:

        return Decimal(
            str(
                valor
                if valor not in (None, "")
                else padrao
            )
        )

    except (
        InvalidOperation,
        ValueError,
        TypeError
    ):

        return Decimal(str(padrao))


def dados_json():

    return request.get_json(silent=True) or {}


def validar_empresa():

    if not session.get("empresa_id"):
        raise PermissionError(
            "Empresa não identificada."
        )


# ============================================================
# INÍCIO
# ============================================================

@app.route("/")
def index():

    if session.get("usuario_id"):
        return redirect(
            url_for("dashboard_page")
        )

    return redirect(
        url_for("login")
    )


# ============================================================
# LOGIN
# ============================================================

@app.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "GET":
        return render_template("login.html")

    email = request.form.get(
        "email", ""
    ).strip().lower()

    senha = request.form.get("senha", "")

    if not email or not senha:

        flash(
            "Informe seu e-mail e sua senha.",
            "error"
        )

        return redirect(url_for("login"))

    try:

        usuario = executar(
            """
            SELECT *
            FROM public.obter_usuario_login(%s)
            """,
            (email,),
            fetchone=True
        )

        if not usuario:

            flash(
                "E-mail ou senha inválidos.",
                "error"
            )

            return redirect(url_for("login"))

        if (
            not usuario["usuario_ativo"]
            or not usuario["empresa_ativa"]
        ):

            flash(
                "Conta ou empresa desativada.",
                "error"
            )

            return redirect(url_for("login"))

        if not check_password_hash(
            usuario["senha_hash"],
            senha
        ):

            flash(
                "E-mail ou senha inválidos.",
                "error"
            )

            return redirect(url_for("login"))

        session.clear()
        session.permanent = True

        session["usuario_id"] = usuario["usuario_id"]
        session["empresa_id"] = usuario["empresa_id"]
        session["nome"] = usuario["nome"]
        session["perfil"] = usuario["perfil"]

        executar(
            """
            UPDATE usuarios
            SET ultimo_acesso = NOW()
            WHERE id = %s
            AND empresa_id = %s
            """,
            (
                usuario["usuario_id"],
                usuario["empresa_id"]
            )
        )

        flash(
            "Bem-vindo ao EmpreendeJá!",
            "success"
        )

        return redirect(
            url_for("dashboard_page")
        )

    except Exception:

        logger.exception("Erro durante login")

        session.clear()

        flash(
            "Não foi possível realizar o login.",
            "error"
        )

        return redirect(url_for("login"))


# ============================================================
# CADASTRO DE EMPRESA E ADMINISTRADOR
# ============================================================

@app.route("/cadastro", methods=["GET", "POST"])
def cadastro():

    if request.method == "GET":
        return render_template("cadastro.html")

    nome_empresa = request.form.get(
        "nome_empresa", ""
    ).strip()

    nome = request.form.get(
        "nome", ""
    ).strip()

    email = request.form.get(
        "email", ""
    ).strip().lower()

    cnpj = re.sub(
        r"\D",
        "",
        request.form.get("cnpj", "")
    ) or None

    senha = request.form.get("senha", "")

    if (
        not nome_empresa
        or not nome
        or not email
        or not senha
    ):

        flash(
            "Preencha todos os campos obrigatórios.",
            "error"
        )

        return redirect(url_for("cadastro"))

    if len(senha) < 8:

        flash(
            "A senha precisa ter pelo menos 8 caracteres.",
            "error"
        )

        return redirect(url_for("cadastro"))

    if not re.fullmatch(
        r"[^\s@]+@[^\s@]+\.[^\s@]+",
        email
    ):

        flash(
            "Informe um e-mail válido.",
            "error"
        )

        return redirect(url_for("cadastro"))

    if cnpj and len(cnpj) != 14:

        flash(
            "O CNPJ deve conter 14 números.",
            "error"
        )

        return redirect(url_for("cadastro"))

    if (
        len(email) > 150
        or len(nome_empresa) > 150
        or len(nome) > 150
    ):

        flash(
            "Um dos campos ultrapassa o limite permitido.",
            "error"
        )

        return redirect(url_for("cadastro"))

    senha_hash = generate_password_hash(senha)

    try:

        with transaction():

            resultado = executar(
                """
                SELECT public.criar_empresa_admin(
                    %s,
                    %s,
                    %s,
                    %s,
                    %s
                ) AS empresa_id
                """,
                (
                    nome_empresa,
                    nome,
                    email,
                    senha_hash,
                    cnpj
                ),
                fetchone=True
            )

            if (
                not resultado
                or not resultado.get("empresa_id")
            ):

                raise RuntimeError(
                    "A função SQL não retornou o ID da empresa."
                )

            logger.info(
                "Empresa cadastrada. ID: %s",
                resultado["empresa_id"]
            )

        flash(
            "Empresa e administrador cadastrados com sucesso! Faça seu login.",
            "success"
        )

        return redirect(url_for("login"))

    except psycopg2.errors.UniqueViolation:

        db = g.get("db")

        if db:
            db.rollback()

        logger.exception(
            "E-mail ou CNPJ duplicado."
        )

        flash(
            "Este e-mail ou CNPJ já está cadastrado.",
            "error"
        )

        return redirect(url_for("cadastro"))

    except psycopg2.Error as erro:

        db = g.get("db")

        if db:
            db.rollback()

        logger.exception(
            "ERRO POSTGRESQL NO CADASTRO"
        )

        logger.error(
            "Mensagem: %s",
            str(erro)
        )

        logger.error(
            "Código SQLSTATE: %s",
            erro.pgcode
        )

        if erro.diag:

            logger.error(
                "Detalhes: %s",
                erro.diag.message_detail
            )

            logger.error(
                "Restrição: %s",
                erro.diag.constraint_name
            )

            logger.error(
                "Tabela: %s",
                erro.diag.table_name
            )

        if app.config["DEBUG"]:

            flash(
                f"Erro PostgreSQL no cadastro: {str(erro)}",
                "error"
            )

        else:

            flash(
                "Falha no cadastro. Consulte os logs do servidor.",
                "error"
            )

        return redirect(url_for("cadastro"))

    except Exception as erro:

        db = g.get("db")

        if db:
            db.rollback()

        logger.exception(
            "ERRO REAL NO CADASTRO: %s",
            str(erro)
        )

        if app.config["DEBUG"]:

            flash(
                f"Erro no cadastro: {str(erro)}",
                "error"
            )

        else:

            flash(
                "Não foi possível cadastrar a empresa. Consulte os logs do servidor.",
                "error"
            )

        return redirect(url_for("cadastro"))


# ============================================================
# ESQUECI MINHA SENHA
# ============================================================

@app.route("/esqueci-senha")
def esqueci_senha():

    return render_template(
        "esqueci_senha.html"
    )


# ============================================================
# LOGOUT
# ============================================================

@app.route("/logout")
def logout():

    session.clear()

    flash(
        "Você saiu do sistema.",
        "success"
    )

    return redirect(url_for("login"))


# ============================================================
# DASHBOARD
# ============================================================

@app.route("/dashboard")
@login_required
def dashboard_page():

    return render_template(
        "index.html",
        nome=session.get("nome"),
        perfil=session.get("perfil")
    )


@app.route("/api/dashboard")
@login_required
def api_dashboard():

    try:

        empresa_id = session["empresa_id"]

        estatisticas = executar(
            """
            SELECT
                (
                    SELECT COUNT(*)
                    FROM clientes
                    WHERE empresa_id = %s
                    AND ativo = TRUE
                ) AS clientes,

                (
                    SELECT COUNT(*)
                    FROM produtos
                    WHERE empresa_id = %s
                    AND ativo = TRUE
                ) AS produtos,

                (
                    SELECT COUNT(*)
                    FROM pedidos
                    WHERE empresa_id = %s
                    AND LOWER(status) NOT IN ('cancelado', 'cancelada')
                ) AS vendas,

                (
                    SELECT COUNT(*)
                    FROM pedidos
                    WHERE empresa_id = %s
                    AND LOWER(status) NOT IN ('cancelado', 'cancelada')
                ) AS pedidos,

                (
                    SELECT COALESCE(SUM(valor), 0)
                    FROM despesas
                    WHERE empresa_id = %s
                ) AS despesas,

                (
                    SELECT COALESCE(SUM(total), 0)
                    FROM pedidos
                    WHERE empresa_id = %s
                    AND LOWER(status) NOT IN ('cancelado', 'cancelada')
                ) - (
                    SELECT COALESCE(SUM(valor), 0)
                    FROM despesas
                    WHERE empresa_id = %s
                ) - (
                    SELECT COALESCE(SUM(quantidade * custo_unitario), 0)
                    FROM pedidos
                    WHERE empresa_id = %s
                    AND LOWER(status) NOT IN ('cancelado', 'cancelada')
                ) AS saldo,

                (
                    SELECT COALESCE(SUM(total), 0)
                    FROM pedidos
                    WHERE empresa_id = %s
                    AND LOWER(status) NOT IN ('cancelado', 'cancelada')
                ) AS faturamento
            """,
            (
                empresa_id,
                empresa_id,
                empresa_id,
                empresa_id,
                empresa_id,
                empresa_id,
                empresa_id,
                empresa_id,
                empresa_id
            ),
            fetchone=True
        )

        recentes = executar(
            """
            SELECT
                p.id,
                COALESCE(p.cliente_nome, c.nome, 'Cliente') AS cliente,
                COALESCE(p.produto_nome, pr.nome, 'Produto') AS produto,
                p.total AS valor,
                p.status,
                p.data_venda AS data
            FROM pedidos p
            LEFT JOIN clientes c
                ON c.id = p.cliente_id
                AND c.empresa_id = p.empresa_id
            LEFT JOIN produtos pr
                ON pr.id = p.produto_id
                AND pr.empresa_id = p.empresa_id
            WHERE p.empresa_id = %s
            ORDER BY p.criado_em DESC
            LIMIT 5
            """,
            (empresa_id,),
            fetchall=True
        )

        mensal = executar(
            """
            SELECT
                TO_CHAR(data_venda, 'Mon') AS mes,
                EXTRACT(MONTH FROM data_venda) AS numero_mes,
                COALESCE(SUM(total), 0) AS faturamento
            FROM pedidos
            WHERE empresa_id = %s
            AND EXTRACT(YEAR FROM data_venda) =
                EXTRACT(YEAR FROM CURRENT_DATE)
            AND LOWER(status) NOT IN ('cancelado', 'cancelada')
            GROUP BY mes, numero_mes
            ORDER BY numero_mes
            """,
            (empresa_id,),
            fetchall=True
        )

        return jsonify({
            "estatisticas": estatisticas,
            "pedidos_recentes": recentes,
            "faturamento_mensal": mensal
        })

    except Exception:

        logger.exception(
            "Erro no dashboard."
        )

        return resposta_erro(
            "Erro ao carregar dashboard.",
            500
        )


# ============================================================
# API: USUÁRIO LOGADO
# ============================================================

@app.route("/api/me")
@login_required
def api_me():

    return jsonify({
        "usuario_id": session.get("usuario_id"),
        "empresa_id": session.get("empresa_id"),
        "nome": session.get("nome"),
        "perfil": session.get("perfil")
    })


# ============================================================
# CRUD GENÉRICO
# ============================================================

CONFIGURACOES = {

    "clientes": {
        "campos": [
            "nome",
            "documento",
            "telefone",
            "email",
            "endereco",
            "observacao"
        ],
        "obrigatorios": ["nome"]
    },

    "fornecedores": {
        "campos": [
            "nome",
            "documento",
            "telefone",
            "email",
            "endereco",
            "observacao"
        ],
        "obrigatorios": ["nome"]
    },

    "produtos": {
        "campos": [
            "nome",
            "descricao",
            "categoria",
            "codigo",
            "preco",
            "custo",
            "estoque",
            "estoque_minimo",
            "unidade"
        ],
        "obrigatorios": ["nome"]
    },

    "insumos": {
        "campos": [
            "nome",
            "codigo",
            "unidade",
            "custo_unitario",
            "estoque",
            "estoque_minimo"
        ],
        "obrigatorios": ["nome"]
    },

    "despesas": {
        "campos": [
            "descricao",
            "categoria",
            "valor",
            "data_despesa",
            "vencimento",
            "status",
            "forma_pagamento",
            "observacao"
        ],
        "obrigatorios": ["descricao", "valor"]
    }
}


def criar_crud(nome_tabela, configuracao):

    @app.route(
        f"/api/{nome_tabela}",
        methods=["GET", "POST"],
        endpoint=f"api_{nome_tabela}"
    )
    @login_required
    def listar_criar():

        empresa_id = session["empresa_id"]

        if request.method == "GET":

            registros = executar(
                f"""
                SELECT *
                FROM {nome_tabela}
                WHERE empresa_id = %s
                ORDER BY id DESC
                """,
                (empresa_id,),
                fetchall=True
            )

            return jsonify(registros)

        dados = dados_json()

        faltando = [
            campo
            for campo in configuracao["obrigatorios"]
            if dados.get(campo) in (None, "")
        ]

        if faltando:

            return resposta_erro(
                "Campos obrigatórios: "
                + ", ".join(faltando)
            )

        campos = [
            campo
            for campo in configuracao["campos"]
            if campo in dados
        ]

        if not campos:

            return resposta_erro(
                "Nenhum campo válido enviado."
            )

        valores = [
            dados[campo]
            for campo in campos
        ]

        colunas = ["empresa_id"] + campos

        parametros = [empresa_id] + valores

        placeholders = ", ".join(
            ["%s"] * len(colunas)
        )

        nomes_colunas = ", ".join(colunas)

        sql = f"""
            INSERT INTO {nome_tabela} ({nomes_colunas})
            VALUES ({placeholders})
            RETURNING *
        """

        try:

            registro = executar(
                sql,
                tuple(parametros),
                fetchone=True
            )

            return jsonify(registro), 201

        except Exception:

            logger.exception(
                "Erro ao inserir %s",
                nome_tabela
            )

            return resposta_erro(
                "Não foi possível salvar o registro.",
                500
            )

    @app.route(
        f"/api/{nome_tabela}/<int:registro_id>",
        methods=["PUT", "DELETE"],
        endpoint=f"api_{nome_tabela}_registro"
    )
    @login_required
    def editar_excluir(registro_id):

        empresa_id = session["empresa_id"]

        if request.method == "DELETE":

            try:

                registro = executar(
                    f"""
                    DELETE FROM {nome_tabela}
                    WHERE id = %s
                    AND empresa_id = %s
                    RETURNING id
                    """,
                    (
                        registro_id,
                        empresa_id
                    ),
                    fetchone=True
                )

                if not registro:

                    return resposta_erro(
                        "Registro não encontrado.",
                        404
                    )

                return jsonify({
                    "mensagem": "Registro excluído."
                })

            except Exception:

                logger.exception(
                    "Erro ao excluir %s",
                    nome_tabela
                )

                return resposta_erro(
                    "Não foi possível excluir.",
                    500
                )

        dados = dados_json()

        campos = [
            campo
            for campo in configuracao["campos"]
            if campo in dados
        ]

        if not campos:

            return resposta_erro(
                "Nenhum campo válido enviado."
            )

        atribuicoes = ", ".join(
            f"{campo} = %s"
            for campo in campos
        )

        parametros = [
            dados[campo]
            for campo in campos
        ]

        parametros.extend([
            registro_id,
            empresa_id
        ])

        try:

            registro = executar(
                f"""
                UPDATE {nome_tabela}
                SET {atribuicoes}
                WHERE id = %s
                AND empresa_id = %s
                RETURNING *
                """,
                tuple(parametros),
                fetchone=True
            )

            if not registro:

                return resposta_erro(
                    "Registro não encontrado.",
                    404
                )

            return jsonify(registro)

        except Exception:

            logger.exception(
                "Erro ao atualizar %s",
                nome_tabela
            )

            return resposta_erro(
                "Não foi possível atualizar.",
                500
            )


for tabela, configuracao in CONFIGURACOES.items():
    criar_crud(tabela, configuracao)


# ============================================================
# API: ESTOQUE
# ============================================================

@app.route("/api/estoque")
@login_required
def api_estoque():

    empresa_id = session["empresa_id"]

    produtos = executar(
        """
        SELECT
            id,
            nome,
            estoque,
            estoque_minimo,
            unidade,
            custo,
            preco,
            CASE
                WHEN estoque <= estoque_minimo THEN 'Baixo'
                ELSE 'Normal'
            END AS situacao
        FROM produtos
        WHERE empresa_id = %s
        AND ativo = TRUE
        ORDER BY nome
        """,
        (empresa_id,),
        fetchall=True
    )

    insumos = executar(
        """
        SELECT
            id,
            nome,
            estoque,
            estoque_minimo,
            unidade,
            custo_unitario
        FROM insumos
        WHERE empresa_id = %s
        AND ativo = TRUE
        ORDER BY nome
        """,
        (empresa_id,),
        fetchall=True
    )

    return jsonify({
        "produtos": produtos,
        "insumos": insumos
    })


# ============================================================
# API: PEDIDOS / VENDAS
# ============================================================

@app.route(
    "/api/pedidos",
    methods=["GET", "POST"]
)
@login_required
def api_pedidos():

    empresa_id = session["empresa_id"]

    if request.method == "GET":

        pedidos = executar(
            """
            SELECT
                p.*,
                COALESCE(c.nome, p.cliente_nome) AS cliente,
                COALESCE(pr.nome, p.produto_nome) AS produto
            FROM pedidos p
            LEFT JOIN clientes c
                ON c.id = p.cliente_id
                AND c.empresa_id = p.empresa_id
            LEFT JOIN produtos pr
                ON pr.id = p.produto_id
                AND pr.empresa_id = p.empresa_id
            WHERE p.empresa_id = %s
            ORDER BY p.id DESC
            """,
            (empresa_id,),
            fetchall=True
        )

        return jsonify(pedidos)

    dados = dados_json()

    produto_id = dados.get("produto_id")
    cliente_id = dados.get("cliente_id")

    quantidade = numero(
        dados.get("quantidade"),
        1
    )

    desconto = numero(
        dados.get("desconto"),
        0
    )

    if (
        not produto_id
        or quantidade <= 0
        or desconto < 0
    ):

        return resposta_erro(
            "Dados de venda inválidos."
        )

    try:

        with transaction():

            produto = executar(
                """
                SELECT *
                FROM produtos
                WHERE id = %s
                AND empresa_id = %s
                AND ativo = TRUE
                FOR UPDATE
                """,
                (
                    produto_id,
                    empresa_id
                ),
                fetchone=True
            )

            if not produto:

                raise ValueError(
                    "Produto não encontrado."
                )

            if produto["estoque"] < quantidade:

                raise ValueError(
                    "Estoque insuficiente."
                )

            cliente = None

            if cliente_id:

                cliente = executar(
                    """
                    SELECT id, nome
                    FROM clientes
                    WHERE id = %s
                    AND empresa_id = %s
                    AND ativo = TRUE
                    """,
                    (
                        cliente_id,
                        empresa_id
                    ),
                    fetchone=True
                )

                if not cliente:

                    raise ValueError(
                        "Cliente não encontrado."
                    )

            valor_unitario = numero(
                produto["preco"]
            )

            custo_unitario = numero(
                produto["custo"]
            )

            total = (
                quantidade * valor_unitario
            ) - desconto

            if total < 0:

                raise ValueError(
                    "Desconto maior que o valor da venda."
                )

            pedido = executar(
                """
                INSERT INTO pedidos (
                    empresa_id,
                    cliente_id,
                    produto_id,
                    cliente_nome,
                    produto_nome,
                    quantidade,
                    valor_unitario,
                    custo_unitario,
                    desconto,
                    total,
                    status,
                    forma_pagamento
                )
                VALUES (
                    %s, %s, %s, %s, %s, %s,
                    %s, %s, %s, %s, %s, %s
                )
                RETURNING *
                """,
                (
                    empresa_id,
                    cliente_id,
                    produto_id,
                    cliente["nome"] if cliente else None,
                    produto["nome"],
                    quantidade,
                    valor_unitario,
                    custo_unitario,
                    desconto,
                    total,
                    dados.get("status", "Concluído"),
                    dados.get("forma_pagamento")
                ),
                fetchone=True
            )

            executar(
                """
                UPDATE produtos
                SET estoque = estoque - %s
                WHERE id = %s
                AND empresa_id = %s
                """,
                (
                    quantidade,
                    produto_id,
                    empresa_id
                )
            )

            executar(
                """
                INSERT INTO movimentos_estoque (
                    empresa_id,
                    produto_id,
                    tipo,
                    quantidade,
                    descricao,
                    origem,
                    origem_id,
                    usuario_id
                )
                VALUES (
                    %s, %s, 'SAIDA', %s,
                    %s, 'VENDA', %s, %s
                )
                """,
                (
                    empresa_id,
                    produto_id,
                    quantidade,
                    "Saída por venda",
                    pedido["id"],
                    session["usuario_id"]
                )
            )

            executar(
                """
                INSERT INTO movimentacoes_financeiras (
                    empresa_id,
                    tipo,
                    descricao,
                    categoria,
                    valor,
                    origem,
                    origem_id
                )
                VALUES (
                    %s, 'ENTRADA', %s, %s, %s,
                    'VENDA', %s
                )
                """,
                (
                    empresa_id,
                    f"Venda #{pedido['id']}",
                    "Vendas",
                    total,
                    pedido["id"]
                )
            )

        return jsonify(pedido), 201

    except ValueError as erro:

        return resposta_erro(str(erro))

    except Exception:

        logger.exception(
            "Erro ao registrar venda."
        )

        return resposta_erro(
            "Não foi possível registrar a venda.",
            500
        )
@app.route("/api/pedidos/<int:pedido_id>", methods=["PUT"])
@login_required
def api_editar_pedido(pedido_id):
    empresa_id = session["empresa_id"]
    dados = dados_json()
    novo_status = dados.get("status")

    if not novo_status:
        return resposta_erro("Informe o novo status.")

    try:
        with transaction():
            pedido = executar(
                """
                SELECT * FROM pedidos
                WHERE id = %s AND empresa_id = %s
                FOR UPDATE
                """,
                (pedido_id, empresa_id),
                fetchone=True
            )
            if not pedido:
                return resposta_erro("Pedido não encontrado.", 404)

            status_antigo = str(pedido["status"] or "").lower()
            status_novo = str(novo_status).lower()

            # Se cancelou uma venda que estava valendo, devolve o estoque
            if status_novo in ("cancelado", "cancelada") and status_antigo not in ("cancelado", "cancelada"):
                executar(
                    """
                    UPDATE produtos SET estoque = estoque + %s
                    WHERE id = %s AND empresa_id = %s
                    """,
                    (pedido["quantidade"], pedido["produto_id"], empresa_id)
                )

            # Se descancelou, tira o estoque de novo
            if status_antigo in ("cancelado", "cancelada") and status_novo not in ("cancelado", "cancelada"):
                executar(
                    """
                    UPDATE produtos SET estoque = estoque - %s
                    WHERE id = %s AND empresa_id = %s
                    """,
                    (pedido["quantidade"], pedido["produto_id"], empresa_id)
                )

            atualizado = executar(
                """
                UPDATE pedidos SET status = %s
                WHERE id = %s AND empresa_id = %s
                RETURNING *
                """,
                (novo_status, pedido_id, empresa_id),
                fetchone=True
            )

        return jsonify(atualizado)
    except Exception:
        logger.exception("Erro ao editar pedido.")
        return resposta_erro("Não foi possível atualizar o status.", 500)

# ============================================================
# API: RELATÓRIOS FINANCEIROS
# ============================================================

@app.route("/api/relatorios/financeiro")
@login_required
def api_relatorio_financeiro():

    empresa_id = session["empresa_id"]

    resultado = executar(
        """
        SELECT
            COALESCE(
                SUM(
                    CASE
                        WHEN tipo = 'ENTRADA' THEN valor
                        ELSE 0
                    END
                ),
                0
            ) AS entradas,

            COALESCE(
                SUM(
                    CASE
                        WHEN tipo = 'SAIDA' THEN valor
                        ELSE 0
                    END
                ),
                0
            ) AS saidas

        FROM movimentacoes_financeiras
        WHERE empresa_id = %s
        """,
        (empresa_id,),
        fetchone=True
    )

    resultado["saldo"] = (
        resultado["entradas"]
        - resultado["saidas"]
    )

    return jsonify(resultado)


# ============================================================
# API: EMPRESA
# ============================================================

@app.route("/api/empresa")
@login_required
def api_empresa():

    empresa = executar(
        """
        SELECT
            id,
            nome,
            cnpj,
            telefone,
            email,
            endereco,
            plano,
            ativo,
            criado_em
        FROM empresas
        WHERE id = %s
        """,
        (session["empresa_id"],),
        fetchone=True
    )

    if not empresa:

        return resposta_erro(
            "Empresa não encontrada.",
            404
        )

    return jsonify(empresa)


# ============================================================
# TRATAMENTO DE ERROS
# ============================================================

@app.errorhandler(404)
def pagina_nao_encontrada(erro):

    if request.path.startswith("/api/"):

        return jsonify({
            "erro": "Endpoint não encontrado."
        }), 404

    return "Página não encontrada.", 404


@app.errorhandler(500)
def erro_interno(erro):

    logger.exception(
        "Erro interno: %s",
        erro
    )

    if request.path.startswith("/api/"):

        return jsonify({
            "erro": "Erro interno do servidor."
        }), 500

    return "Erro interno do servidor.", 500


# ============================================================
# INICIALIZAÇÃO
# ============================================================

if __name__ == "__main__":

    app.run(
        host="0.0.0.0",
        port=int(os.getenv("PORT", 5000)),
        debug=(
            os.getenv(
                "FLASK_DEBUG",
                "false"
            ).lower() == "true"
        )
    )
