
import os
import sys
import logging
from decimal import Decimal, InvalidOperation
from functools import wraps
from datetime import datetime
from contextlib import contextmanager

import psycopg2
from psycopg2.extras import RealDictCursor

from flask import (
    Flask, render_template, request, redirect,
    url_for, session, jsonify, flash, g
)

from werkzeug.security import (
    generate_password_hash,
    check_password_hash
)

from dotenv import load_dotenv


# ============================================================
# CONFIGURAÇÕES
# ============================================================

load_dotenv()

app = Flask(__name__)

app.secret_key = os.getenv("SECRET_KEY")

if not app.secret_key:
    raise RuntimeError("Configure SECRET_KEY nas variáveis de ambiente.")

DATABASE_URL = os.getenv("DATABASE_URL")

if not DATABASE_URL:
    raise RuntimeError(
        "DATABASE_URL não configurada. Informe a conexão PostgreSQL do Supabase."
    )

app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=(
        os.getenv("FLASK_ENV", "").lower() == "production"
    ),
    PERMANENT_SESSION_LIFETIME=60 * 60 * 8
)

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


# ============================================================
# CONEXÃO COM SUPABASE
# ============================================================

def get_db():
    """Mantém uma conexão por contexto de requisição."""

    if "db" not in g:
        g.db = psycopg2.connect(
            DATABASE_URL,
            sslmode="require",
            connect_timeout=10,
            cursor_factory=RealDictCursor
        )

    return g.db


@app.teardown_appcontext
def close_db(exception=None):
    db = g.pop("db", None)

    if db is not None:
        if exception:
            try:
                db.rollback()
            except Exception:
                logger.exception("Erro ao desfazer transação.")

        db.close()


@contextmanager
def transaction():
    """
    Executa operações em uma transação.
    O execute() não confirma operações automaticamente
    quando está dentro deste contexto.
    """

    db = get_db()
    depth = getattr(g, "_transaction_depth", 0)

    g._transaction_depth = depth + 1

    try:
        if depth == 0:
            with db:
                yield db
        else:
            yield db

    except Exception:
        if depth == 0:
            db.rollback()
        raise

    finally:
        g._transaction_depth = depth


def execute(sql, params=(), fetchone=False, fetchall=False):
    """
    Executa SQL.

    Fora de transaction(): confirma automaticamente alterações.
    Dentro de transaction(): deixa o commit/rollback para o contexto.
    """

    db = get_db()
    dentro_transacao = getattr(g, "_transaction_depth", 0) > 0

    try:
        with db.cursor() as cursor:
            cursor.execute(sql, params)

            if fetchone:
                resultado = cursor.fetchone()

            elif fetchall:
                resultado = cursor.fetchall()

            else:
                resultado = cursor.rowcount

        if not dentro_transacao:
            db.commit()

        return resultado

    except Exception:
        if not dentro_transacao:
            db.rollback()

        raise


# ============================================================
# RESPOSTAS E CONVERSÕES
# ============================================================

def clean_data(value):
    if isinstance(value, dict):
        return {
            key: clean_data(val)
            for key, val in value.items()
        }

    if isinstance(value, list):
        return [clean_data(item) for item in value]

    if isinstance(value, Decimal):
        return float(value)

    if isinstance(value, datetime):
        return value.isoformat()

    return value


def success(data=None, message=None, status=200):
    response = {}

    if data is not None:
        response["data"] = clean_data(data)

    if message:
        response["message"] = message

    return jsonify(response), status


def error(message, status=400):
    return jsonify({"error": message}), status


def get_json():
    return request.get_json(silent=True) or {}


def to_decimal(value, default=0):
    try:
        if value in (None, ""):
            return Decimal(str(default))

        numero = Decimal(str(value).replace(",", "."))

        if not numero.is_finite():
            raise ValueError("Valor numérico inválido.")

        return numero

    except (InvalidOperation, ValueError):
        raise ValueError("Valor numérico inválido.")


# ============================================================
# AUTENTICAÇÃO E AUTORIZAÇÃO
# ============================================================

def get_empresa_id():
    usuario = session.get("usuario")

    if not usuario:
        return None

    return usuario.get("empresa_id")


def login_required(function):
    @wraps(function)
    def decorated(*args, **kwargs):

        if not session.get("usuario"):

            if request.path.startswith("/api/"):
                return error(
                    "Sessão expirada. Faça login novamente.",
                    401
                )

            return redirect(url_for("login"))

        return function(*args, **kwargs)

    return decorated


def admin_required(function):
    @wraps(function)
    @login_required
    def decorated(*args, **kwargs):

        if session["usuario"].get("perfil") != "admin":
            return error(
                "Acesso permitido somente ao administrador.",
                403
            )

        return function(*args, **kwargs)

    return decorated


# ============================================================
# AUTENTICAÇÃO
# ============================================================

@app.route("/")
def index():

    if session.get("usuario"):
        return render_template("index.html")

    return redirect(url_for("login"))


@app.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "GET":

        if session.get("usuario"):
            return redirect(url_for("index"))

        return render_template("login.html")

    dados = request.form if request.form else get_json()

    email = str(dados.get("email", "")).strip().lower()
    senha = str(dados.get("senha", ""))

    if not email or not senha:

        flash("Informe seu e-mail e sua senha.", "error")

        if request.is_json:
            return error("Informe seu e-mail e sua senha.")

        return redirect(url_for("login"))

    usuario = execute("""
        SELECT
            id,
            empresa_id,
            nome,
            email,
            senha_hash,
            perfil,
            ativo
        FROM usuarios
        WHERE LOWER(email) = %s
        LIMIT 1
    """, (email,), fetchone=True)

    if (
        not usuario
        or not usuario["ativo"]
        or not check_password_hash(usuario["senha_hash"], senha)
    ):

        flash("E-mail ou senha inválidos.", "error")

        if request.is_json:
            return error("E-mail ou senha inválidos.", 401)

        return redirect(url_for("login"))

    session.clear()
    session.permanent = True

    session["usuario"] = {
        "id": usuario["id"],
        "empresa_id": usuario["empresa_id"],
        "nome": usuario["nome"],
        "email": usuario["email"],
        "perfil": usuario["perfil"]
    }

    if request.is_json:
        return success(session["usuario"], "Login realizado.")

    return redirect(url_for("index"))


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/api/me")
@login_required
def api_me():
    return success(session["usuario"])


# ============================================================
# CADASTRO DE EMPRESA E PRIMEIRO ADMINISTRADOR
# ============================================================

@app.route("/api/empresas", methods=["POST"])
def cadastrar_empresa():

    dados = get_json()

    nome_empresa = str(
        dados.get("nome_empresa", "")
    ).strip()

    nome_usuario = str(
        dados.get("nome", "")
    ).strip()

    email = str(
        dados.get("email", "")
    ).strip().lower()

    senha = str(dados.get("senha", ""))

    cnpj = str(
        dados.get("cnpj", "")
    ).strip() or None

    if (
        not nome_empresa
        or not nome_usuario
        or not email
        or len(senha) < 8
    ):
        return error(
            "Informe empresa, nome, e-mail e senha com pelo menos 8 caracteres."
        )

    senha_hash = generate_password_hash(senha)

    try:

        with transaction() as db:

            with db.cursor() as cursor:

                cursor.execute("""
                    INSERT INTO empresas (nome, cnpj)
                    VALUES (%s, %s)
                    RETURNING id
                """, (nome_empresa, cnpj))

                empresa_id = cursor.fetchone()["id"]

                cursor.execute("""
                    INSERT INTO usuarios (
                        empresa_id,
                        nome,
                        email,
                        senha_hash,
                        perfil
                    )
                    VALUES (%s, %s, %s, %s, 'admin')
                    RETURNING id
                """, (
                    empresa_id,
                    nome_usuario,
                    email,
                    senha_hash
                ))

                usuario_id = cursor.fetchone()["id"]

        return success({
            "empresa_id": empresa_id,
            "usuario_id": usuario_id
        }, "Empresa e administrador cadastrados.", 201)

    except psycopg2.errors.UniqueViolation:
        return error(
            "Este e-mail ou CNPJ já está cadastrado.",
            409
        )

    except Exception:
        logger.exception("Erro ao cadastrar empresa.")
        return error("Não foi possível cadastrar a empresa.", 500)


# ============================================================
# SEGURANÇA MULTIEMPRESA
# ============================================================

def registro_da_empresa(tabela, registro_id):

    empresa_id = get_empresa_id()

    return execute(
        f"""
        SELECT *
        FROM {tabela}
        WHERE id = %s
        AND empresa_id = %s
        """,
        (registro_id, empresa_id),
        fetchone=True
    )


def validar_referencia(tabela, registro_id):

    if not registro_id:
        return True

    resultado = execute(
        f"""
        SELECT id
        FROM {tabela}
        WHERE id = %s
        AND empresa_id = %s
        """,
        (registro_id, get_empresa_id()),
        fetchone=True
    )

    return resultado is not None


# ============================================================
# CONFIGURAÇÃO DOS MÓDULOS
# ============================================================

MODULOS = {

    "clientes": {
        "tabela": "clientes",
        "campos": [
            "nome", "telefone", "email", "observacao"
        ],
        "obrigatorios": ["nome"]
    },

    "fornecedores": {
        "tabela": "fornecedores",
        "campos": [
            "nome", "telefone", "email", "documento"
        ],
        "obrigatorios": ["nome"]
    },

    "produtos": {
        "tabela": "produtos",
        "campos": [
            "nome", "descricao", "categoria",
            "preco", "custo", "estoque",
            "estoque_minimo", "unidade"
        ],
        "obrigatorios": ["nome"]
    },

    "insumos": {
        "tabela": "insumos",
        "campos": [
            "nome", "unidade", "custo_unitario",
            "estoque", "estoque_minimo"
        ],
        "obrigatorios": ["nome"]
    },

    "compras": {
        "tabela": "compras",
        "campos": [
            "fornecedor_id", "descricao",
            "quantidade", "valor_total",
            "data_compra", "status"
        ],
        "obrigatorios": ["descricao"]
    },

    "producoes": {
        "tabela": "producoes",
        "campos": [
            "produto_id", "produto_nome",
            "quantidade", "custo_total",
            "status", "data_producao"
        ],
        "obrigatorios": ["quantidade"]
    },

    "pedidos": {
        "tabela": "pedidos",
        "campos": [
            "cliente_id", "produto_id",
            "cliente_nome", "produto_nome",
            "quantidade", "valor_unitario",
            "total", "status", "data_venda"
        ],
        "obrigatorios": ["quantidade"]
    },

    "despesas": {
        "tabela": "despesas",
        "campos": [
            "descricao", "categoria",
            "valor", "data_despesa", "status"
        ],
        "obrigatorios": ["descricao", "valor"]
    }
}


# ============================================================
# CRUD — LISTAGEM E CADASTRO
# ============================================================

@app.route("/api/<modulo>", methods=["GET", "POST"])
@login_required
def api_modulo(modulo):

    if modulo not in MODULOS:
        return error("Módulo não encontrado.", 404)

    config = MODULOS[modulo]
    tabela = config["tabela"]
    empresa_id = get_empresa_id()

    if request.method == "GET":

        registros = execute(
            f"""
            SELECT *
            FROM {tabela}
            WHERE empresa_id = %s
            ORDER BY id DESC
            """,
            (empresa_id,),
            fetchall=True
        )

        return success(registros)

    dados = get_json()

    for campo in config["obrigatorios"]:

        if dados.get(campo) in (None, ""):
            return error(f"O campo {campo} é obrigatório.")

    campos = [
        campo
        for campo in config["campos"]
        if campo in dados
    ]

    if modulo == "compras":

        if dados.get("fornecedor_id"):

            if not validar_referencia(
                "fornecedores",
                dados["fornecedor_id"]
            ):
                return error(
                    "Fornecedor não pertence à sua empresa.",
                    403
                )

    if modulo in ("pedidos", "producoes"):

        if dados.get("produto_id"):

            if not validar_referencia(
                "produtos",
                dados["produto_id"]
            ):
                return error(
                    "Produto não pertence à sua empresa.",
                    403
                )

    try:

        valores = [dados[campo] for campo in campos]

        if modulo == "pedidos":

            quantidade = to_decimal(
                dados.get("quantidade", 1)
            )

            valor = to_decimal(
                dados.get("valor_unitario", 0)
            )

            if quantidade <= 0:
                return error("A quantidade deve ser maior que zero.")

            if valor < 0:
                return error("O valor unitário não pode ser negativo.")

            total = quantidade * valor

            campos = [
                campo for campo in campos
                if campo != "total"
            ]

            valores = [dados[campo] for campo in campos]

            campos.append("total")
            valores.append(total)

        colunas = ["empresa_id"] + campos

        placeholders = [
            "%s" for _ in colunas
        ]

        valores = [empresa_id] + valores

        sql = f"""
            INSERT INTO {tabela} ({", ".join(colunas)})
            VALUES ({", ".join(placeholders)})
            RETURNING *
        """

        with transaction() as db:

            with db.cursor() as cursor:

                # Para pedidos com produto, bloqueia a linha
                # do produto antes de verificar o estoque.

                produto = None

                if modulo == "pedidos" and dados.get("produto_id"):

                    cursor.execute("""
                        SELECT id, estoque
                        FROM produtos
                        WHERE id = %s
                        AND empresa_id = %s
                        FOR UPDATE
                    """, (
                        dados["produto_id"],
                        empresa_id
                    ))

                    produto = cursor.fetchone()

                    if not produto:
                        raise ValueError("Produto não encontrado.")

                    if produto["estoque"] < quantidade:
                        raise ValueError(
                            "Estoque insuficiente para esta venda."
                        )

                cursor.execute(sql, valores)

                registro = cursor.fetchone()

                # Baixa automática do estoque na venda.

                if modulo == "pedidos" and produto:

                    cursor.execute("""
                        UPDATE produtos
                        SET estoque = estoque - %s
                        WHERE id = %s
                        AND empresa_id = %s
                    """, (
                        quantidade,
                        registro["produto_id"],
                        empresa_id
                    ))

                    cursor.execute("""
                        INSERT INTO movimentos_estoque (
                            empresa_id,
                            produto_id,
                            tipo,
                            quantidade,
                            descricao
                        )
                        VALUES (%s, %s, 'SAIDA', %s, %s)
                    """, (
                        empresa_id,
                        registro["produto_id"],
                        quantidade,
                        "Saída por venda"
                    ))

        return success(
            registro,
            "Cadastro realizado.",
            201
        )

    except ValueError as exc:
        return error(str(exc))

    except Exception:
        logger.exception(
            "Erro ao cadastrar no módulo %s",
            modulo
        )

        return error(
            "Não foi possível concluir o cadastro.",
            500
        )


# ============================================================
# CRUD — EDIÇÃO E EXCLUSÃO
# ============================================================

@app.route(
    "/api/<modulo>/<int:registro_id>",
    methods=["GET", "PUT", "DELETE"]
)
@login_required
def api_modulo_item(modulo, registro_id):

    if modulo not in MODULOS:
        return error("Módulo não encontrado.", 404)

    config = MODULOS[modulo]
    tabela = config["tabela"]
    empresa_id = get_empresa_id()

    registro = registro_da_empresa(
        tabela,
        registro_id
    )

    if not registro:
        return error("Registro não encontrado.", 404)

    if request.method == "GET":
        return success(registro)

    if request.method == "DELETE":

        try:

            with transaction() as db:

                with db.cursor() as cursor:

                    cursor.execute(
                        f"""
                        DELETE FROM {tabela}
                        WHERE id = %s
                        AND empresa_id = %s
                        """,
                        (registro_id, empresa_id)
                    )

            return success(message="Registro excluído.")

        except Exception:

            logger.exception("Erro ao excluir registro.")

            return error(
                "Não foi possível excluir. Verifique se existem vínculos.",
                409
            )

    dados = get_json()

    campos = [
        campo
        for campo in config["campos"]
        if campo in dados
    ]

    if not campos:
        return error("Nenhum campo válido foi enviado.")

    if modulo == "compras" and dados.get("fornecedor_id"):

        if not validar_referencia(
            "fornecedores",
            dados["fornecedor_id"]
        ):
            return error(
                "Fornecedor não pertence à sua empresa.",
                403
            )

    if modulo in ("pedidos", "producoes") and dados.get("produto_id"):

        if not validar_referencia(
            "produtos",
            dados["produto_id"]
        ):
            return error(
                "Produto não pertence à sua empresa.",
                403
            )

    if modulo == "pedidos":
        return error(
            "Para preservar o estoque, não é permitido editar uma venda "
            "por esta rota. Cancele a venda e registre uma nova."
        )

    atribuicoes = ", ".join(
        f"{campo} = %s"
        for campo in campos
    )

    valores = [
        dados[campo]
        for campo in campos
    ]

    valores.extend([
        registro_id,
        empresa_id
    ])

    try:

        atualizado = execute(
            f"""
            UPDATE {tabela}
            SET {atribuicoes}
            WHERE id = %s
            AND empresa_id = %s
            RETURNING *
            """,
            tuple(valores),
            fetchone=True
        )

        return success(
            atualizado,
            "Registro atualizado."
        )

    except Exception:

        logger.exception("Erro ao atualizar registro.")

        return error(
            "Não foi possível atualizar o registro.",
            500
        )


# ============================================================
# DASHBOARD
# ============================================================

@app.route("/api/dashboard")
@login_required
def dashboard():

    empresa_id = get_empresa_id()

    dados = execute("""
        SELECT

            (SELECT COUNT(*)
             FROM clientes
             WHERE empresa_id = %s) AS total_clientes,

            (SELECT COUNT(*)
             FROM produtos
             WHERE empresa_id = %s) AS total_produtos,

            (SELECT COUNT(*)
             FROM pedidos
             WHERE empresa_id = %s) AS total_vendas,

            (SELECT COALESCE(SUM(total), 0)
             FROM pedidos
             WHERE empresa_id = %s
             AND LOWER(status) NOT IN ('cancelado', 'cancelada')) AS faturamento,

            (SELECT COALESCE(SUM(valor), 0)
             FROM despesas
             WHERE empresa_id = %s) AS despesas,

            (SELECT COALESCE(SUM(estoque * custo), 0)
             FROM produtos
             WHERE empresa_id = %s) AS valor_estoque,

            (SELECT COUNT(*)
             FROM produtos
             WHERE empresa_id = %s
             AND estoque <= estoque_minimo) AS produtos_baixo_estoque

    """, (
        empresa_id,
        empresa_id,
        empresa_id,
        empresa_id,
        empresa_id,
        empresa_id,
        empresa_id
    ), fetchone=True)

    dados["lucro_bruto_estimado"] = (
        float(dados["faturamento"])
        - float(dados["despesas"])
    )

    dados["ultimas_vendas"] = execute("""
        SELECT *
        FROM pedidos
        WHERE empresa_id = %s
        ORDER BY id DESC
        LIMIT 5
    """, (empresa_id,), fetchall=True)

    dados["estoque_baixo"] = execute("""
        SELECT
            id,
            nome,
            estoque,
            estoque_minimo,
            unidade
        FROM produtos
        WHERE empresa_id = %s
        AND estoque <= estoque_minimo
        ORDER BY estoque ASC
        LIMIT 10
    """, (empresa_id,), fetchall=True)

    return success(dados)


# ============================================================
# RELATÓRIOS
# ============================================================

@app.route("/api/relatorios")
@login_required
def relatorios():

    empresa_id = get_empresa_id()

    vendas = execute("""
        SELECT
            TO_CHAR(data_venda, 'YYYY-MM') AS periodo,
            SUM(total) AS total
        FROM pedidos
        WHERE empresa_id = %s
        AND LOWER(status) NOT IN ('cancelado', 'cancelada')
        GROUP BY TO_CHAR(data_venda, 'YYYY-MM')
        ORDER BY periodo
    """, (empresa_id,), fetchall=True)

    despesas = execute("""
        SELECT
            TO_CHAR(data_despesa, 'YYYY-MM') AS periodo,
            SUM(valor) AS total
        FROM despesas
        WHERE empresa_id = %s
        GROUP BY TO_CHAR(data_despesa, 'YYYY-MM')
        ORDER BY periodo
    """, (empresa_id,), fetchall=True)

    categorias = execute("""
        SELECT
            COALESCE(categoria, 'Sem categoria') AS categoria,
            SUM(valor) AS total
        FROM despesas
        WHERE empresa_id = %s
        GROUP BY categoria
        ORDER BY total DESC
    """, (empresa_id,), fetchall=True)

    return success({
        "vendas_mensais": vendas,
        "despesas_mensais": despesas,
        "despesas_por_categoria": categorias
    })


# ============================================================
# ESTOQUE
# ============================================================

@app.route("/api/estoque")
@login_required
def listar_estoque():

    empresa_id = get_empresa_id()

    produtos = execute("""
        SELECT
            id,
            nome,
            categoria,
            estoque,
            estoque_minimo,
            unidade,
            custo,
            preco
        FROM produtos
        WHERE empresa_id = %s
        ORDER BY nome
    """, (empresa_id,), fetchall=True)

    insumos = execute("""
        SELECT
            id,
            nome,
            estoque,
            estoque_minimo,
            unidade,
            custo_unitario
        FROM insumos
        WHERE empresa_id = %s
        ORDER BY nome
    """, (empresa_id,), fetchall=True)

    return success({
        "produtos": produtos,
        "insumos": insumos
    })


@app.route("/api/estoque/movimentar", methods=["POST"])
@login_required
def movimentar_estoque():

    dados = get_json()

    produto_id = dados.get("produto_id")
    insumo_id = dados.get("insumo_id")

    tipo = str(
        dados.get("tipo", "")
    ).upper()

    descricao = str(
        dados.get("descricao", "")
    ).strip()

    try:

        quantidade = to_decimal(
            dados.get("quantidade")
        )

        if quantidade <= 0:
            return error(
                "A quantidade precisa ser maior que zero."
            )

        if tipo not in ("ENTRADA", "SAIDA"):
            return error(
                "Tipo deve ser ENTRADA ou SAIDA."
            )

        if bool(produto_id) == bool(insumo_id):
            return error(
                "Informe somente um produto ou um insumo."
            )

        empresa_id = get_empresa_id()

        with transaction() as db:

            with db.cursor() as cursor:

                if produto_id:

                    cursor.execute("""
                        SELECT estoque
                        FROM produtos
                        WHERE id = %s
                        AND empresa_id = %s
                        FOR UPDATE
                    """, (
                        produto_id,
                        empresa_id
                    ))

                    item = cursor.fetchone()

                    tabela = "produtos"
                    campo = "produto_id"

                else:

                    cursor.execute("""
                        SELECT estoque
                        FROM insumos
                        WHERE id = %s
                        AND empresa_id = %s
                        FOR UPDATE
                    """, (
                        insumo_id,
                        empresa_id
                    ))

                    item = cursor.fetchone()

                    tabela = "insumos"
                    campo = "insumo_id"

                if not item:
                    raise ValueError(
                        "Item não encontrado nesta empresa."
                    )

                if tipo == "SAIDA" and item["estoque"] < quantidade:
                    raise ValueError(
                        "Estoque insuficiente."
                    )

                operador = (
                    "+" if tipo == "ENTRADA" else "-"
                )

                registro_id = produto_id or insumo_id

                cursor.execute(
                    f"""
                    UPDATE {tabela}
                    SET estoque = estoque {operador} %s
                    WHERE id = %s
                    AND empresa_id = %s
                    """,
                    (
                        quantidade,
                        registro_id,
                        empresa_id
                    )
                )

                cursor.execute(f"""
                    INSERT INTO movimentos_estoque (
                        empresa_id,
                        {campo},
                        tipo,
                        quantidade,
                        descricao
                    )
                    VALUES (%s, %s, %s, %s, %s)
                """, (
                    empresa_id,
                    registro_id,
                    tipo,
                    quantidade,
                    descricao
                ))

        return success(
            message="Estoque atualizado."
        )

    except ValueError as exc:
        return error(str(exc))

    except Exception:

        logger.exception(
            "Erro ao movimentar estoque."
        )

        return error(
            "Não foi possível movimentar o estoque.",
            500
        )


@app.route("/api/estoque/movimentos")
@login_required
def historico_estoque():

    movimentos = execute("""
        SELECT *
        FROM movimentos_estoque
        WHERE empresa_id = %s
        ORDER BY id DESC
        LIMIT 100
    """, (get_empresa_id(),), fetchall=True)

    return success(movimentos)


# ============================================================
# PROFESSOR EMPREENDE — CONVERSAS
# ============================================================

@app.route("/api/ia/conversas", methods=["GET", "POST"])
@login_required
def ia_conversas():

    empresa_id = get_empresa_id()
    usuario_id = session["usuario"]["id"]

    if request.method == "GET":

        conversas = execute("""
            SELECT
                id,
                titulo,
                criado_em
            FROM ia_conversas
            WHERE empresa_id = %s
            AND usuario_id = %s
            ORDER BY id DESC
        """, (
            empresa_id,
            usuario_id
        ), fetchall=True)

        return success(conversas)

    dados = get_json()

    titulo = str(
        dados.get("titulo", "Nova conversa")
    ).strip()[:200]

    conversa = execute("""
        INSERT INTO ia_conversas (
            empresa_id,
            usuario_id,
            titulo
        )
        VALUES (%s, %s, %s)
        RETURNING *
    """, (
        empresa_id,
        usuario_id,
        titulo or "Nova conversa"
    ), fetchone=True)

    return success(
        conversa,
        "Conversa criada.",
        201
    )


@app.route(
    "/api/ia/conversas/<int:conversa_id>/mensagens",
    methods=["GET", "POST"]
)
@login_required
def ia_mensagens(conversa_id):

    empresa_id = get_empresa_id()
    usuario_id = session["usuario"]["id"]

    conversa = execute("""
        SELECT id
        FROM ia_conversas
        WHERE id = %s
        AND empresa_id = %s
        AND usuario_id = %s
    """, (
        conversa_id,
        empresa_id,
        usuario_id
    ), fetchone=True)

    if not conversa:
        return error(
            "Conversa não encontrada.",
            404
        )

    if request.method == "GET":

        mensagens = execute("""
            SELECT
                id,
                papel,
                mensagem,
                criado_em
            FROM ia_mensagens
            WHERE conversa_id = %s
            AND empresa_id = %s
            AND usuario_id = %s
            ORDER BY id
        """, (
            conversa_id,
            empresa_id,
            usuario_id
        ), fetchall=True)

        return success(mensagens)

    dados = get_json()

    mensagem = str(
        dados.get("mensagem", "")
    ).strip()

    papel = str(
        dados.get("papel", "user")
    )

    if not mensagem:
        return error("Digite uma mensagem.")

    if papel not in ("user", "assistant"):
        return error("Papel de mensagem inválido.")

    registro = execute("""
        INSERT INTO ia_mensagens (
            empresa_id,
            conversa_id,
            usuario_id,
            papel,
            mensagem
        )
        VALUES (%s, %s, %s, %s, %s)
        RETURNING *
    """, (
        empresa_id,
        conversa_id,
        usuario_id,
        papel,
        mensagem
    ), fetchone=True)

    return success(
        registro,
        "Mensagem armazenada.",
        201
    )


# ============================================================
# ADMINISTRAÇÃO DE USUÁRIOS
# ============================================================

@app.route("/api/usuarios", methods=["GET", "POST"])
@admin_required
def api_usuarios():

    empresa_id = get_empresa_id()

    if request.method == "GET":

        usuarios = execute("""
            SELECT
                id,
                nome,
                email,
                perfil,
                ativo,
                criado_em
            FROM usuarios
            WHERE empresa_id = %s
            ORDER BY id DESC
        """, (empresa_id,), fetchall=True)

        return success(usuarios)

    dados = get_json()

    nome = str(
        dados.get("nome", "")
    ).strip()

    email = str(
        dados.get("email", "")
    ).strip().lower()

    senha = str(
        dados.get("senha", "")
    )

    perfil = str(
        dados.get("perfil", "usuario")
    )

    if not nome or not email or len(senha) < 8:
        return error(
            "Informe nome, e-mail e senha com pelo menos 8 caracteres."
        )

    if perfil not in ("admin", "usuario"):
        return error("Perfil inválido.")

    try:

        usuario = execute("""
            INSERT INTO usuarios (
                empresa_id,
                nome,
                email,
                senha_hash,
                perfil
            )
            VALUES (%s, %s, %s, %s, %s)
            RETURNING id, nome, email, perfil, ativo
        """, (
            empresa_id,
            nome,
            email,
            generate_password_hash(senha),
            perfil
        ), fetchone=True)

        return success(
            usuario,
            "Usuário cadastrado.",
            201
        )

    except psycopg2.errors.UniqueViolation:

        return error(
            "Este e-mail já está cadastrado.",
            409
        )

    except Exception:

        logger.exception(
            "Erro ao cadastrar usuário."
        )

        return error(
            "Não foi possível cadastrar o usuário.",
            500
        )


# ============================================================
# INFORMAÇÕES DA EMPRESA
# ============================================================

@app.route("/api/empresa")
@login_required
def api_empresa():

    empresa = execute("""
        SELECT
            id,
            nome,
            cnpj,
            criado_em
        FROM empresas
        WHERE id = %s
    """, (
        get_empresa_id(),
    ), fetchone=True)

    if not empresa:
        return error(
            "Empresa não encontrada.",
            404
        )

    return success(empresa)


# ============================================================
# CRIAÇÃO DO PRIMEIRO ADMINISTRADOR PELO TERMINAL
# ============================================================

def criar_admin():

    nome_empresa = os.getenv(
        "ADMIN_COMPANY",
        "Empresa de Demonstração"
    )

    nome = os.getenv(
        "ADMIN_NAME",
        "Administrador"
    )

    email = os.getenv(
        "ADMIN_EMAIL",
        ""
    ).strip().lower()

    senha = os.getenv(
        "ADMIN_PASSWORD",
        ""
    )

    if not email or len(senha) < 8:
        raise RuntimeError(
            "Configure ADMIN_EMAIL e ADMIN_PASSWORD "
            "(mínimo de 8 caracteres)."
        )

    existente = execute("""
        SELECT id
        FROM usuarios
        WHERE LOWER(email) = %s
    """, (
        email,
    ), fetchone=True)

    if existente:
        print("Este administrador já existe.")
        return

    with transaction() as db:

        with db.cursor() as cursor:

            cursor.execute("""
                INSERT INTO empresas (nome)
                VALUES (%s)
                RETURNING id
            """, (
                nome_empresa,
            ))

            empresa_id = cursor.fetchone()["id"]

            cursor.execute("""
                INSERT INTO usuarios (
                    empresa_id,
                    nome,
                    email,
                    senha_hash,
                    perfil
                )
                VALUES (%s, %s, %s, %s, 'admin')
            """, (
                empresa_id,
                nome,
                email,
                generate_password_hash(senha)
            ))

    print("Administrador criado com sucesso.")
    print(f"Empresa ID: {empresa_id}")
    print(f"E-mail: {email}")


# ============================================================
# TRATAMENTO DE ERROS
# ============================================================

@app.errorhandler(404)
def pagina_nao_encontrada(exc):

    if request.path.startswith("/api/"):
        return error(
            "Recurso não encontrado.",
            404
        )

    return "Página não encontrada.", 404


@app.errorhandler(500)
def erro_interno(exc):

    logger.exception(
        "Erro interno da aplicação: %s",
        exc
    )

    if request.path.startswith("/api/"):
        return error(
            "Ocorreu um erro interno no servidor.",
            500
        )

    return "Ocorreu um erro interno no servidor.", 500


# ============================================================
# INICIALIZAÇÃO
# ============================================================

if __name__ == "__main__":

    if len(sys.argv) > 1 and sys.argv[1] == "criar-admin":

        criar_admin()

    else:

        app.run(
            host="0.0.0.0",
            port=int(os.getenv("PORT", 5000)),
            debug=(
                os.getenv("FLASK_DEBUG", "false").lower()
                == "true"
            )
        )
