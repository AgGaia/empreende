
import os
import sys
import click
import psycopg2

from decimal import Decimal, InvalidOperation
from datetime import date
from functools import wraps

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

from psycopg2.extras import RealDictCursor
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

app.config["SECRET_KEY"] = os.getenv("SECRET_KEY")

DATABASE_URL = os.getenv("DATABASE_URL")

if not app.config["SECRET_KEY"]:
    raise RuntimeError("Configure SECRET_KEY nas variáveis de ambiente.")

if not DATABASE_URL:
    raise RuntimeError("Configure DATABASE_URL com a conexão do Supabase.")


# ============================================================
# CONEXÃO COM SUPABASE POSTGRESQL
# ============================================================

def conectar():
    url = DATABASE_URL

    if url.startswith("postgres://"):
        url = url.replace("postgres://", "postgresql://", 1)

    return psycopg2.connect(
        url,
        cursor_factory=RealDictCursor,
        connect_timeout=15,
        sslmode="require"
    )


def consultar(sql, parametros=(), um=False):
    conexao = conectar()

    try:
        with conexao.cursor() as cursor:
            cursor.execute(sql, parametros)

            if cursor.description:
                resultado = cursor.fetchall()

                if um:
                    return resultado[0] if resultado else None

                return resultado

            return None

    finally:
        conexao.close()


def executar(sql, parametros=(), retornar=False):
    conexao = conectar()

    try:
        with conexao:
            with conexao.cursor() as cursor:
                cursor.execute(sql, parametros)

                if retornar:
                    return cursor.fetchone()

                return True

    except Exception:
        conexao.rollback()
        raise

    finally:
        conexao.close()


# ============================================================
# FUNÇÕES AUXILIARES
# ============================================================

def resposta_erro(mensagem, status=400):
    return jsonify({
        "sucesso": False,
        "mensagem": mensagem
    }), status


def obter_empresa():
    return session.get("empresa_id")


def obter_valor_decimal(valor, campo):
    try:
        numero = Decimal(str(valor).replace(",", "."))

        if not numero.is_finite() or numero < 0:
            raise ValueError()

        return numero

    except (InvalidOperation, ValueError, TypeError):
        raise ValueError(f"Valor inválido no campo {campo}.")


def usuario_logado(funcao):
    @wraps(funcao)
    def verificar(*args, **kwargs):
        if not session.get("usuario_id"):
            return jsonify({
                "sucesso": False,
                "mensagem": "Sessão expirada."
            }), 401

        return funcao(*args, **kwargs)

    return verificar


def empresa_ativa():
    empresa_id = obter_empresa()

    if not empresa_id:
        return False

    empresa = consultar(
        """
        SELECT id
        FROM empresas
        WHERE id = %s AND ativo = TRUE
        """,
        (empresa_id,),
        um=True
    )

    return empresa is not None


def obter_dados_json():
    return request.get_json(silent=True) or {}


# ============================================================
# PÁGINAS
# ============================================================

@app.route("/")
def inicio():
    if session.get("usuario_id"):
        return redirect(url_for("dashboard"))

    return redirect(url_for("login"))


@app.route("/login", methods=["GET", "POST"])
def login():

    if session.get("usuario_id"):
        return redirect(url_for("dashboard"))

    if request.method == "POST":

        email = request.form.get("email", "").strip().lower()
        senha = request.form.get("senha", "")

        if not email or not senha:
            flash("Informe seu e-mail e sua senha.", "erro")
            return redirect(url_for("login"))

        usuario = consultar(
            """
            SELECT
                u.id,
                u.nome,
                u.email,
                u.senha_hash,
                u.perfil,
                u.empresa_id,
                u.ativo,
                e.ativo AS empresa_ativa
            FROM usuarios u
            INNER JOIN empresas e
                ON e.id = u.empresa_id
            WHERE LOWER(u.email) = %s
            LIMIT 1
            """,
            (email,),
            um=True
        )

        if (
            not usuario
            or not usuario["ativo"]
            or not usuario["empresa_ativa"]
            or not check_password_hash(
                usuario["senha_hash"], senha
            )
        ):
            flash("E-mail ou senha incorretos.", "erro")
            return redirect(url_for("login"))

        session.clear()

        session["usuario_id"] = usuario["id"]
        session["empresa_id"] = usuario["empresa_id"]
        session["nome"] = usuario["nome"]
        session["perfil"] = usuario["perfil"]

        return redirect(url_for("dashboard"))

    return render_template("login.html")


@app.route("/dashboard")
@usuario_logado
def dashboard():

    if not empresa_ativa():
        session.clear()
        return redirect(url_for("login"))

    return render_template(
        "index.html",
        nome=session.get("nome"),
        perfil=session.get("perfil")
    )


@app.route("/sair")
def sair():
    session.clear()
    return redirect(url_for("login"))


# ============================================================
# DASHBOARD / ESTATÍSTICAS
# ============================================================

@app.route("/api/dashboard")
@usuario_logado
def api_dashboard():

    empresa_id = obter_empresa()

    if not empresa_ativa():
        return resposta_erro("Empresa não encontrada ou inativa.", 403)

    try:

        estatisticas = consultar(
            """
            SELECT
                COALESCE((
                    SELECT SUM(valor)
                    FROM pedidos
                    WHERE empresa_id = %s
                    AND status NOT IN ('cancelado', 'cancelada')
                ), 0) AS faturamento,

                (
                    SELECT COUNT(*)
                    FROM clientes
                    WHERE empresa_id = %s
                ) AS clientes,

                (
                    SELECT COUNT(*)
                    FROM produtos
                    WHERE empresa_id = %s
                ) AS produtos,

                (
                    SELECT COUNT(*)
                    FROM pedidos
                    WHERE empresa_id = %s
                ) AS pedidos,

                COALESCE((
                    SELECT SUM(valor)
                    FROM despesas
                    WHERE empresa_id = %s
                ), 0) AS despesas
            """,
            (
                empresa_id,
                empresa_id,
                empresa_id,
                empresa_id,
                empresa_id
            ),
            um=True
        )

        faturamento = Decimal(str(estatisticas["faturamento"]))
        despesas = Decimal(str(estatisticas["despesas"]))

        estatisticas["saldo"] = faturamento - despesas

        for chave in ["faturamento", "despesas", "saldo"]:
            estatisticas[chave] = float(estatisticas[chave])

        pedidos_recentes = consultar(
            """
            SELECT
                c.nome AS cliente,
                p.nome AS produto,
                v.data,
                v.valor,
                v.status
            FROM pedidos v
            INNER JOIN clientes c
                ON c.id = v.cliente_id
            INNER JOIN produtos p
                ON p.id = v.produto_id
            WHERE v.empresa_id = %s
            ORDER BY v.id DESC
            LIMIT 5
            """,
            (empresa_id,)
        )

        faturamento_mensal = consultar(
            """
            SELECT
                EXTRACT(MONTH FROM data)::INTEGER AS numero_mes,
                SUM(valor) AS faturamento
            FROM pedidos
            WHERE empresa_id = %s
            AND EXTRACT(YEAR FROM data) = EXTRACT(YEAR FROM CURRENT_DATE)
            AND status NOT IN ('cancelado', 'cancelada')
            GROUP BY EXTRACT(MONTH FROM data)
            ORDER BY numero_mes
            """,
            (empresa_id,)
        )

        for item in pedidos_recentes:
            item["valor"] = float(item["valor"])

        for item in faturamento_mensal:
            item["faturamento"] = float(item["faturamento"])

        return jsonify({
            "estatisticas": estatisticas,
            "pedidos_recentes": pedidos_recentes,
            "faturamento_mensal": faturamento_mensal
        })

    except Exception:
        app.logger.exception("Erro no dashboard.")
        return resposta_erro("Erro ao carregar o painel.", 500)


# ============================================================
# CLIENTES
# ============================================================

@app.route("/api/clientes", methods=["GET", "POST"])
@usuario_logado
def api_clientes():

    empresa_id = obter_empresa()

    if request.method == "GET":

        lista = consultar(
            """
            SELECT id, nome, email, telefone, cidade
            FROM clientes
            WHERE empresa_id = %s
            ORDER BY nome
            """,
            (empresa_id,)
        )

        return jsonify(lista)

    dados = obter_dados_json()

    nome = str(dados.get("nome", "")).strip()

    if not nome:
        return resposta_erro("Informe o nome do cliente.")

    try:

        cliente = executar(
            """
            INSERT INTO clientes
                (empresa_id, nome, email, telefone, cidade)
            VALUES (%s, %s, %s, %s, %s)
            RETURNING id
            """,
            (
                empresa_id,
                nome,
                dados.get("email"),
                dados.get("telefone"),
                dados.get("cidade")
            ),
            retornar=True
        )

        return jsonify({
            "sucesso": True,
            "id": cliente["id"]
        }), 201

    except Exception:
        app.logger.exception("Erro ao cadastrar cliente.")
        return resposta_erro("Não foi possível cadastrar o cliente.", 500)


@app.route("/api/clientes/<int:id>", methods=["PUT", "DELETE"])
@usuario_logado
def api_cliente_individual(id):

    empresa_id = obter_empresa()

    cliente = consultar(
        """
        SELECT id FROM clientes
        WHERE id = %s AND empresa_id = %s
        """,
        (id, empresa_id),
        um=True
    )

    if not cliente:
        return resposta_erro("Cliente não encontrado.", 404)

    if request.method == "DELETE":

        try:
            executar(
                """
                DELETE FROM clientes
                WHERE id = %s AND empresa_id = %s
                """,
                (id, empresa_id)
            )

            return jsonify({"sucesso": True})

        except psycopg2.errors.ForeignKeyViolation:
            return resposta_erro(
                "Não é possível excluir um cliente que possui vendas registradas."
            )

        except Exception:
            app.logger.exception("Erro ao excluir cliente.")
            return resposta_erro("Erro ao excluir cliente.", 500)

    dados = obter_dados_json()

    nome = str(dados.get("nome", "")).strip()

    if not nome:
        return resposta_erro("Informe o nome do cliente.")

    try:
        executar(
            """
            UPDATE clientes
            SET nome = %s,
                email = %s,
                telefone = %s,
                cidade = %s
            WHERE id = %s AND empresa_id = %s
            """,
            (
                nome,
                dados.get("email"),
                dados.get("telefone"),
                dados.get("cidade"),
                id,
                empresa_id
            )
        )

        return jsonify({"sucesso": True})

    except Exception:
        app.logger.exception("Erro ao atualizar cliente.")
        return resposta_erro("Erro ao atualizar cliente.", 500)


# ============================================================
# PRODUTOS E ESTOQUE
# ============================================================

@app.route("/api/produtos", methods=["GET", "POST"])
@usuario_logado
def api_produtos():

    empresa_id = obter_empresa()

    if request.method == "GET":

        lista = consultar(
            """
            SELECT id, nome, custo, preco, estoque
            FROM produtos
            WHERE empresa_id = %s
            ORDER BY nome
            """,
            (empresa_id,)
        )

        for item in lista:
            item["custo"] = float(item["custo"])
            item["preco"] = float(item["preco"])

        return jsonify(lista)

    dados = obter_dados_json()

    nome = str(dados.get("nome", "")).strip()

    if not nome:
        return resposta_erro("Informe o nome do produto.")

    try:

        custo = obter_valor_decimal(dados.get("custo"), "custo")
        preco = obter_valor_decimal(dados.get("preco"), "preço")

        estoque = int(dados.get("quantidade", 0))

        if estoque < 0:
            raise ValueError("Estoque não pode ser negativo.")

        produto = executar(
            """
            INSERT INTO produtos
                (empresa_id, nome, custo, preco, estoque)
            VALUES (%s, %s, %s, %s, %s)
            RETURNING id
            """,
            (empresa_id, nome, custo, preco, estoque),
            retornar=True
        )

        return jsonify({
            "sucesso": True,
            "id": produto["id"]
        }), 201

    except (ValueError, InvalidOperation) as erro:
        return resposta_erro(str(erro))

    except Exception:
        app.logger.exception("Erro ao cadastrar produto.")
        return resposta_erro("Não foi possível cadastrar o produto.", 500)


@app.route("/api/produtos/<int:id>", methods=["PUT", "DELETE"])
@usuario_logado
def api_produto_individual(id):

    empresa_id = obter_empresa()

    produto = consultar(
        """
        SELECT id FROM produtos
        WHERE id = %s AND empresa_id = %s
        """,
        (id, empresa_id),
        um=True
    )

    if not produto:
        return resposta_erro("Produto não encontrado.", 404)

    if request.method == "DELETE":

        try:
            executar(
                """
                DELETE FROM produtos
                WHERE id = %s AND empresa_id = %s
                """,
                (id, empresa_id)
            )

            return jsonify({"sucesso": True})

        except psycopg2.errors.ForeignKeyViolation:
            return resposta_erro(
                "Não é possível excluir um produto que possui vendas registradas."
            )

        except Exception:
            app.logger.exception("Erro ao excluir produto.")
            return resposta_erro("Erro ao excluir produto.", 500)

    dados = obter_dados_json()

    nome = str(dados.get("nome", "")).strip()

    if not nome:
        return resposta_erro("Informe o nome do produto.")

    try:

        custo = obter_valor_decimal(dados.get("custo"), "custo")
        preco = obter_valor_decimal(dados.get("preco"), "preço")
        estoque = int(dados.get("quantidade", 0))

        if estoque < 0:
            raise ValueError("Estoque não pode ser negativo.")

        executar(
            """
            UPDATE produtos
            SET nome = %s,
                custo = %s,
                preco = %s,
                estoque = %s
            WHERE id = %s AND empresa_id = %s
            """,
            (
                nome,
                custo,
                preco,
                estoque,
                id,
                empresa_id
            )
        )

        return jsonify({"sucesso": True})

    except (ValueError, InvalidOperation) as erro:
        return resposta_erro(str(erro))

    except Exception:
        app.logger.exception("Erro ao atualizar produto.")
        return resposta_erro("Erro ao atualizar produto.", 500)


# ============================================================
# VENDAS E PEDIDOS
# ============================================================

@app.route("/api/pedidos", methods=["GET", "POST"])
@usuario_logado
def api_pedidos():

    empresa_id = obter_empresa()

    if request.method == "GET":

        lista = consultar(
            """
            SELECT
                v.id,
                c.nome AS cliente,
                p.nome AS produto,
                v.quantidade,
                v.valor,
                v.data,
                v.status
            FROM pedidos v
            INNER JOIN clientes c ON c.id = v.cliente_id
            INNER JOIN produtos p ON p.id = v.produto_id
            WHERE v.empresa_id = %s
            ORDER BY v.id DESC
            """,
            (empresa_id,)
        )

        for item in lista:
            item["valor"] = float(item["valor"])

        return jsonify(lista)

    dados = obter_dados_json()

    cliente_nome = str(dados.get("cliente", "")).strip()
    produto_nome = str(dados.get("produto", "")).strip()
    status = str(dados.get("status", "pendente")).lower()

    status_validos = [
        "pendente",
        "andamento",
        "concluido",
        "cancelado"
    ]

    if status not in status_validos:
        return resposta_erro("Status de venda inválido.")

    try:

        quantidade = int(dados.get("quantidade", 0))

        if quantidade <= 0:
            return resposta_erro("Quantidade deve ser maior que zero.")

        conexao = conectar()

        try:

            with conexao:
                with conexao.cursor() as cursor:

                    cursor.execute(
                        """
                        SELECT id
                        FROM clientes
                        WHERE empresa_id = %s
                        AND nome = %s
                        LIMIT 1
                        """,
                        (empresa_id, cliente_nome)
                    )

                    cliente = cursor.fetchone()

                    if not cliente:
                        raise ValueError("Cliente não encontrado.")

                    cursor.execute(
                        """
                        SELECT id, preco, estoque
                        FROM produtos
                        WHERE empresa_id = %s
                        AND nome = %s
                        FOR UPDATE
                        """,
                        (empresa_id, produto_nome)
                    )

                    produto = cursor.fetchone()

                    if not produto:
                        raise ValueError("Produto não encontrado.")

                    if produto["estoque"] < quantidade:
                        raise ValueError(
                            "Estoque insuficiente para esta venda."
                        )

                    valor = Decimal(str(produto["preco"])) * quantidade

                    cursor.execute(
                        """
                        INSERT INTO pedidos
                        (
                            empresa_id,
                            cliente_id,
                            produto_id,
                            quantidade,
                            valor,
                            status,
                            data
                        )
                        VALUES (%s, %s, %s, %s, %s, %s, CURRENT_DATE)
                        RETURNING id
                        """,
                        (
                            empresa_id,
                            cliente["id"],
                            produto["id"],
                            quantidade,
                            valor,
                            status
                        )
                    )

                    pedido = cursor.fetchone()

                    if status != "cancelado":

                        cursor.execute(
                            """
                            UPDATE produtos
                            SET estoque = estoque - %s
                            WHERE id = %s
                            AND empresa_id = %s
                            """,
                            (
                                quantidade,
                                produto["id"],
                                empresa_id
                            )
                        )

            return jsonify({
                "sucesso": True,
                "id": pedido["id"],
                "valor": float(valor)
            }), 201

        finally:
            conexao.close()

    except ValueError as erro:
        return resposta_erro(str(erro))

    except Exception:
        app.logger.exception("Erro ao registrar venda.")
        return resposta_erro("Não foi possível registrar a venda.", 500)


@app.route("/api/pedidos/<int:id>", methods=["DELETE"])
@usuario_logado
def api_excluir_pedido(id):

    empresa_id = obter_empresa()

    conexao = conectar()

    try:

        with conexao:
            with conexao.cursor() as cursor:

                cursor.execute(
                    """
                    SELECT id, produto_id, quantidade, status
                    FROM pedidos
                    WHERE id = %s AND empresa_id = %s
                    FOR UPDATE
                    """,
                    (id, empresa_id)
                )

                pedido = cursor.fetchone()

                if not pedido:
                    return resposta_erro("Venda não encontrada.", 404)

                if pedido["status"] != "cancelado":

                    cursor.execute(
                        """
                        UPDATE produtos
                        SET estoque = estoque + %s
                        WHERE id = %s AND empresa_id = %s
                        """,
                        (
                            pedido["quantidade"],
                            pedido["produto_id"],
                            empresa_id
                        )
                    )

                cursor.execute(
                    """
                    DELETE FROM pedidos
                    WHERE id = %s AND empresa_id = %s
                    """,
                    (id, empresa_id)
                )

        return jsonify({"sucesso": True})

    except Exception:
        app.logger.exception("Erro ao excluir venda.")
        return resposta_erro("Erro ao excluir venda.", 500)

    finally:
        conexao.close()


# ============================================================
# DESPESAS E FINANCEIRO
# ============================================================

@app.route("/api/despesas", methods=["GET", "POST"])
@usuario_logado
def api_despesas():

    empresa_id = obter_empresa()

    if request.method == "GET":

        lista = consultar(
            """
            SELECT id, descricao, categoria, valor, data
            FROM despesas
            WHERE empresa_id = %s
            ORDER BY data DESC, id DESC
            """,
            (empresa_id,)
        )

        for item in lista:
            item["valor"] = float(item["valor"])

        return jsonify(lista)

    dados = obter_dados_json()

    descricao = str(dados.get("descricao", "")).strip()
    categoria = str(dados.get("categoria", "Geral")).strip()

    if not descricao:
        return resposta_erro("Informe a descrição da despesa.")

    try:

        valor = obter_valor_decimal(dados.get("valor"), "valor")
        data_despesa = dados.get("data") or date.today().isoformat()

        executar(
            """
            INSERT INTO despesas
                (empresa_id, descricao, categoria, valor, data)
            VALUES (%s, %s, %s, %s, %s)
            """,
            (
                empresa_id,
                descricao,
                categoria or "Geral",
                valor,
                data_despesa
            )
        )

        return jsonify({"sucesso": True}), 201

    except (ValueError, InvalidOperation) as erro:
        return resposta_erro(str(erro))

    except Exception:
        app.logger.exception("Erro ao registrar despesa.")
        return resposta_erro("Não foi possível registrar a despesa.", 500)


@app.route("/api/despesas/<int:id>", methods=["PUT", "DELETE"])
@usuario_logado
def api_despesa_individual(id):

    empresa_id = obter_empresa()

    despesa = consultar(
        """
        SELECT id
        FROM despesas
        WHERE id = %s AND empresa_id = %s
        """,
        (id, empresa_id),
        um=True
    )

    if not despesa:
        return resposta_erro("Despesa não encontrada.", 404)

    if request.method == "DELETE":

        executar(
            """
            DELETE FROM despesas
            WHERE id = %s AND empresa_id = %s
            """,
            (id, empresa_id)
        )

        return jsonify({"sucesso": True})

    dados = obter_dados_json()

    descricao = str(dados.get("descricao", "")).strip()

    if not descricao:
        return resposta_erro("Informe a descrição.")

    try:

        valor = obter_valor_decimal(dados.get("valor"), "valor")

        executar(
            """
            UPDATE despesas
            SET descricao = %s,
                categoria = %s,
                valor = %s,
                data = %s
            WHERE id = %s AND empresa_id = %s
            """,
            (
                descricao,
                dados.get("categoria", "Geral"),
                valor,
                dados.get("data"),
                id,
                empresa_id
            )
        )

        return jsonify({"sucesso": True})

    except (ValueError, InvalidOperation) as erro:
        return resposta_erro(str(erro))

    except Exception:
        app.logger.exception("Erro ao atualizar despesa.")
        return resposta_erro("Erro ao atualizar despesa.", 500)


# ============================================================
# VERIFICAÇÃO DE CONEXÃO
# ============================================================

@app.route("/health")
def health():

    try:
        resultado = consultar(
            "SELECT NOW() AS horario",
            um=True
        )

        return jsonify({
            "status": "online",
            "database": "Supabase PostgreSQL",
            "conexao": "estabelecida",
            "horario": resultado["horario"].isoformat()
        })

    except Exception:
        app.logger.exception("Falha na conexão com o banco.")
        return jsonify({
            "status": "erro",
            "database": "Supabase PostgreSQL",
            "conexao": "indisponivel"
        }), 503


# ============================================================
# CRIAÇÃO DE USUÁRIO ADMINISTRADOR
# EXECUTAR: python app.py criar-admin
# ============================================================

def criar_admin():

    print("\nEMPREENDEJÁ | CRIAR ADMINISTRADOR\n")

    nome_empresa = input("Nome da empresa: ").strip()
    nome = input("Nome do administrador: ").strip()
    email = input("E-mail: ").strip().lower()
    senha = click.prompt("Senha", hide_input=True, confirmation_prompt=True)

    if not nome_empresa or not nome or not email or not senha:
        print("Todos os campos são obrigatórios.")
        return

    conexao = conectar()

    try:

        with conexao:
            with conexao.cursor() as cursor:

                cursor.execute(
                    """
                    INSERT INTO empresas (nome)
                    VALUES (%s)
                    RETURNING id
                    """,
                    (nome_empresa,)
                )

                empresa = cursor.fetchone()

                cursor.execute(
                    """
                    INSERT INTO usuarios
                    (
                        empresa_id,
                        nome,
                        email,
                        senha_hash,
                        perfil
                    )
                    VALUES (%s, %s, %s, %s, 'admin')
                    RETURNING id
                    """,
                    (
                        empresa["id"],
                        nome,
                        email,
                        generate_password_hash(senha)
                    )
                )

                usuario = cursor.fetchone()

        print("\nAdministrador criado com sucesso!")
        print("Empresa:", empresa["id"])
        print("Usuário:", usuario["id"])
        print("E-mail:", email)

    except psycopg2.errors.UniqueViolation:
        print("Este e-mail já está cadastrado.")

    except Exception:
        app.logger.exception("Erro ao criar administrador.")
        print("Não foi possível criar o administrador.")

    finally:
        conexao.close()


# ============================================================
# EXECUÇÃO
# ============================================================

if __name__ == "__main__":

    if len(sys.argv) > 1 and sys.argv[1] == "criar-admin":
        criar_admin()

    else:
        app.run(
            host="0.0.0.0",
            port=int(os.getenv("PORT", 5000)),
            debug=os.getenv("FLASK_DEBUG", "false").lower() == "true"
        )
