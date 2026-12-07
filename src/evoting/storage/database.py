"""Camada de Armazenamento e Banco de Dados do Sistema de Votação Eletrônica Segura.

Implementa modelos ORM em SQLAlchemy 2.0, gerenciamento de sessões e auxiliares
de persistência para eleitores, autoridades, blocos imutáveis do quadro de avisos,
recibos e resultados de apuração.
"""

import json
from collections.abc import Generator
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Engine,
    Integer,
    String,
    Text,
    create_engine,
)
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from evoting.config.params import DEFAULT_DATABASE_PATH


class Base(DeclarativeBase):
    """Classe declarativa base para todos os modelos ORM do SQLAlchemy."""


class ElectionMetaModel(Base):
    """Armazena a configuração de alto nível e o status da eleição."""

    __tablename__ = "election_metadata"

    id = Column(Integer, primary_key=True, autoincrement=True)
    election_id = Column(String(64), unique=True, nullable=False)
    description = Column(String(255), nullable=True)
    joint_public_key_h = Column(Text, nullable=False)
    modulus_p = Column(Text, nullable=False)
    generator_g = Column(Integer, nullable=False)
    status = Column(String(32), default="CREATED")  # CREATED, VOTING, TALLYING, CLOSED
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))


class VoterModel(Base):
    """Persiste identidades de eleitores registrados e suas credenciais públicas."""

    __tablename__ = "voters"

    id = Column(Integer, primary_key=True, autoincrement=True)
    voter_id = Column(String(128), unique=True, nullable=False, index=True)
    rsa_public_key_pem = Column(Text, nullable=False)
    has_voted = Column(Boolean, default=False, nullable=False)
    registered_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))


class AuthorityModel(Base):
    """Persiste autoridades eleitorais e suas parcelas de chave pública."""

    __tablename__ = "authorities"

    id = Column(Integer, primary_key=True, autoincrement=True)
    authority_id = Column(Integer, unique=True, nullable=False)
    name = Column(String(128), nullable=False)
    public_key_h = Column(Text, nullable=False)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))


class BulletinBlockModel(Base):
    """Persiste blocos somente de anexação do livro-razão público do quadro de avisos."""

    __tablename__ = "bulletin_board"

    index = Column(Integer, primary_key=True, autoincrement=False)
    previous_hash = Column(String(64), nullable=False)
    block_hash = Column(String(64), nullable=False, unique=True)
    voter_id = Column(String(128), nullable=False)
    ballot_payload_json = Column(Text, nullable=False)
    voter_signature_hex = Column(Text, nullable=False)
    timestamp = Column(String(64), nullable=False)


class ReceiptModel(Base):
    """Persiste recibos emitidos aos eleitores confirmando inclusão no quadro de avisos."""

    __tablename__ = "receipts"

    id = Column(Integer, primary_key=True, autoincrement=True)
    receipt_id = Column(String(64), unique=True, nullable=False)
    block_index = Column(Integer, nullable=False)
    voter_id = Column(String(128), nullable=False)
    block_hash = Column(String(64), nullable=False)
    server_signature_hex = Column(Text, nullable=False)
    issued_at = Column(String(64), nullable=False)


class TallyResultModel(Base):
    """Persiste os resultados finais decifrados da eleição por candidato."""

    __tablename__ = "tally_results"

    id = Column(Integer, primary_key=True, autoincrement=True)
    candidate = Column(String(128), unique=True, nullable=False)
    c1_product = Column(Text, nullable=False)
    c2_product = Column(Text, nullable=False)
    total_votes = Column(Integer, nullable=False)
    tallied_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))


def get_engine(db_path: str = DEFAULT_DATABASE_PATH) -> Engine:
    """Cria e retorna um engine de banco de dados SQLAlchemy para SQLite.

    Args:
        db_path (str, optional): Caminho para o arquivo do banco SQLite.
            Precondition: ``isinstance(db_path, str) and len(db_path) > 0``.

    Returns:
        Engine: Instância de engine SQLAlchemy configurada.
            Postcondition: ``result is not None``.
    """
    assert isinstance(db_path, str) and len(db_path) > 0, "db_path deve ser uma string não vazia."

    connection_url = f"sqlite:///{db_path}"
    result = create_engine(connection_url, echo=False)

    assert result is not None, "result não pode ser None."
    return result


def get_session_factory(engine: Engine | None = None, db_path: str = DEFAULT_DATABASE_PATH) -> sessionmaker[Session]:
    """Cria e retorna uma fábrica ``sessionmaker`` vinculada ao engine.

    Args:
        engine (Engine | None, optional): Engine SQLAlchemy existente.
            Precondition: ``engine is None or hasattr(engine, "connect")``.
        db_path (str, optional): Caminho do banco usado caso ``engine`` seja ``None``.
            Precondition: ``isinstance(db_path, str) and len(db_path) > 0``.

    Returns:
        sessionmaker: Fábrica de sessões SQLAlchemy.
            Postcondition: ``result is not None``.
    """
    assert isinstance(db_path, str) and len(db_path) > 0, "db_path deve ser uma string não vazia."

    if engine is None:
        engine = get_engine(db_path)
    result = sessionmaker(bind=engine, expire_on_commit=False)

    assert result is not None, "result não pode ser None."
    return result


@contextmanager
def get_db_session(
    db_path: str = DEFAULT_DATABASE_PATH,
) -> Generator[Session, None, None]:
    """Gerenciador de contexto para sessões transacionais de banco de dados.

    Abre uma sessão, realiza ``commit`` em caso de sucesso, ``rollback`` em
    caso de exceção e fecha a sessão ao finalizar.

    Args:
        db_path (str, optional): Caminho para o arquivo do banco SQLite.
            Precondition: ``isinstance(db_path, str) and len(db_path) > 0``.

    Yields:
        Session: Sessão ativa do SQLAlchemy.
    """
    assert isinstance(db_path, str) and len(db_path) > 0, "db_path deve ser uma string não vazia."

    engine = get_engine(db_path)
    session_factory = sessionmaker(bind=engine, expire_on_commit=False)
    session: Session = session_factory()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


def init_db(db_path: str = DEFAULT_DATABASE_PATH) -> None:
    """Inicializa o esquema do banco de dados, criando todas as tabelas se ausentes.

    Args:
        db_path (str, optional): Caminho para o arquivo do banco SQLite.
            Precondition: ``isinstance(db_path, str) and len(db_path) > 0``.
    """
    assert isinstance(db_path, str) and len(db_path) > 0, "db_path deve ser uma string não vazia."

    engine = get_engine(db_path)
    Base.metadata.create_all(engine)


def drop_db(db_path: str = DEFAULT_DATABASE_PATH) -> None:
    """Remove todas as tabelas do banco de dados (para limpeza em testes).

    Args:
        db_path (str, optional): Caminho para o arquivo do banco SQLite.
            Precondition: ``isinstance(db_path, str) and len(db_path) > 0``.
    """
    assert isinstance(db_path, str) and len(db_path) > 0, "db_path deve ser uma string não vazia."

    engine = get_engine(db_path)
    Base.metadata.drop_all(engine)


# Funções auxiliares de CRUD
def save_voter(session: Session, voter_id: str, public_key_pem: str) -> VoterModel:
    """Registra um novo eleitor no banco de dados.

    Args:
        session (Session): Sessão ativa do SQLAlchemy.
            Precondition: ``isinstance(session, Session)``.
        voter_id (str): Identificador único do eleitor.
            Precondition: ``isinstance(voter_id, str) and len(voter_id) > 0``.
        public_key_pem (str): Chave pública RSA do eleitor em formato PEM.
            Precondition: ``isinstance(public_key_pem, str) and len(public_key_pem) > 0``.

    Returns:
        VoterModel: Modelo ORM do eleitor persistido na sessão.
            Postcondition: ``isinstance(result, VoterModel) and result.voter_id == voter_id``.
    """
    assert isinstance(session, Session), "session deve ser uma Session."
    assert isinstance(voter_id, str) and len(voter_id) > 0, "voter_id deve ser uma string não vazia."
    assert isinstance(public_key_pem, str) and len(public_key_pem) > 0, "public_key_pem deve ser uma string não vazia."

    voter = VoterModel(voter_id=voter_id, rsa_public_key_pem=public_key_pem, has_voted=False)
    session.add(voter)

    assert isinstance(voter, VoterModel) and voter.voter_id == voter_id, (
        "voter deve corresponder ao voter_id informado."
    )
    return voter


def get_voter(session: Session, voter_id: str) -> VoterModel | None:
    """Recupera o modelo do eleitor pelo ``voter_id``.

    Args:
        session (Session): Sessão ativa do SQLAlchemy.
            Precondition: ``isinstance(session, Session)``.
        voter_id (str): Identificador único do eleitor.
            Precondition: ``isinstance(voter_id, str) and len(voter_id) > 0``.

    Returns:
        VoterModel | None: O modelo ``VoterModel`` encontrado ou ``None``.
            Postcondition: ``result is None or isinstance(result, VoterModel)``.
    """
    assert isinstance(session, Session), "session deve ser uma Session."
    assert isinstance(voter_id, str) and len(voter_id) > 0, "voter_id deve ser uma string não vazia."

    result = session.query(VoterModel).filter_by(voter_id=voter_id).first()

    assert result is None or isinstance(result, VoterModel), "result deve ser VoterModel ou None."
    return result


def mark_voter_voted(session: Session, voter_id: str) -> bool:
    """Marca um eleitor como tendo depositado seu voto.

    Args:
        session (Session): Sessão ativa do SQLAlchemy.
            Precondition: ``isinstance(session, Session)``.
        voter_id (str): Identificador único do eleitor.
            Precondition: ``isinstance(voter_id, str) and len(voter_id) > 0``.

    Returns:
        bool: ``True`` se o eleitor foi encontrado e atualizado, ``False`` caso contrário.
            Postcondition: ``isinstance(result, bool)``.
    """
    assert isinstance(session, Session), "session deve ser uma Session."
    assert isinstance(voter_id, str) and len(voter_id) > 0, "voter_id deve ser uma string não vazia."

    voter = get_voter(session, voter_id)
    if voter:
        voter.has_voted = True
        result = True
    else:
        result = False

    assert isinstance(result, bool), "result deve ser um booleano."
    return result


def save_authority(session: Session, authority_id: int, name: str, public_key_h: str) -> AuthorityModel:
    """Salva um registro de metadados de autoridade eleitoral.

    Args:
        session (Session): Sessão ativa do SQLAlchemy.
            Precondition: ``isinstance(session, Session)``.
        authority_id (int): Identificador numérico único da autoridade.
            Precondition: ``isinstance(authority_id, int)``.
        name (str): Nome legível da autoridade.
            Precondition: ``isinstance(name, str) and len(name) > 0``.
        public_key_h (str): Parcela da chave pública da autoridade em string.
            Precondition: ``isinstance(public_key_h, str) and len(public_key_h) > 0``.

    Returns:
        AuthorityModel: Modelo ORM da autoridade persistido na sessão.
            Postcondition: ``isinstance(result, AuthorityModel) and result.authority_id == authority_id``.
    """
    assert isinstance(session, Session), "session deve ser uma Session."
    assert isinstance(authority_id, int), "authority_id deve ser um inteiro."
    assert isinstance(name, str) and len(name) > 0, "name deve ser uma string não vazia."
    assert isinstance(public_key_h, str) and len(public_key_h) > 0, "public_key_h deve ser uma string não vazia."

    auth = AuthorityModel(authority_id=authority_id, name=name, public_key_h=public_key_h)
    session.add(auth)

    assert isinstance(auth, AuthorityModel) and auth.authority_id == authority_id, (
        "auth deve corresponder ao authority_id informado."
    )
    return auth


def get_authorities(session: Session) -> list[AuthorityModel]:
    """Recupera todas as autoridades registradas ordenadas por ``authority_id``.

    Args:
        session (Session): Sessão ativa do SQLAlchemy.
            Precondition: ``isinstance(session, Session)``.

    Returns:
        list[AuthorityModel]: Lista de autoridades registradas.
            Postcondition: ``isinstance(result, list)``.
    """
    assert isinstance(session, Session), "session deve ser uma Session."

    result = session.query(AuthorityModel).order_by(AuthorityModel.authority_id).all()

    assert isinstance(result, list), "result deve ser uma lista."
    return result


def save_bulletin_block(
    session: Session,
    index: int,
    previous_hash: str,
    block_hash: str,
    voter_id: str,
    ballot_payload: dict[str, Any],
    voter_signature_hex: str,
    timestamp: str,
) -> BulletinBlockModel:
    """Anexa um bloco de cédula verificado ao banco de dados do quadro de avisos.

    Args:
        session (Session): Sessão ativa do SQLAlchemy.
            Precondition: ``isinstance(session, Session)``.
        index (int): Índice sequencial do bloco no livro-razão.
            Precondition: ``isinstance(index, int) and index >= 0``.
        previous_hash (str): Hash SHA-256 do bloco anterior.
            Precondition: ``isinstance(previous_hash, str) and len(previous_hash) > 0``.
        block_hash (str): Hash SHA-256 calculado para este bloco.
            Precondition: ``isinstance(block_hash, str) and len(block_hash) > 0``.
        voter_id (str): Identificador do eleitor autor da cédula.
            Precondition: ``isinstance(voter_id, str) and len(voter_id) > 0``.
        ballot_payload (dict[str, Any]): Payload da cédula cifrada.
            Precondition: ``isinstance(ballot_payload, dict)``.
        voter_signature_hex (str): Assinatura digital do eleitor em hexadecimal.
            Precondition: ``isinstance(voter_signature_hex, str)``.
        timestamp (str): Carimbo de data/hora ISO 8601 UTC.
            Precondition: ``isinstance(timestamp, str) and len(timestamp) > 0``.

    Returns:
        BulletinBlockModel: Modelo ORM do bloco persistido na sessão.
            Postcondition: ``isinstance(result, BulletinBlockModel) and result.index == index``.
    """
    assert isinstance(session, Session), "session deve ser uma Session."
    assert isinstance(index, int) and index >= 0, "index deve ser um inteiro não negativo."
    assert isinstance(previous_hash, str) and len(previous_hash) > 0, "previous_hash deve ser uma string não vazia."
    assert isinstance(block_hash, str) and len(block_hash) > 0, "block_hash deve ser uma string não vazia."
    assert isinstance(voter_id, str) and len(voter_id) > 0, "voter_id deve ser uma string não vazia."
    assert isinstance(ballot_payload, dict), "ballot_payload deve ser um dicionário."
    assert isinstance(voter_signature_hex, str), "voter_signature_hex deve ser uma string."
    assert isinstance(timestamp, str) and len(timestamp) > 0, "timestamp deve ser uma string não vazia."

    block = BulletinBlockModel(
        index=index,
        previous_hash=previous_hash,
        block_hash=block_hash,
        voter_id=voter_id,
        ballot_payload_json=json.dumps(ballot_payload, sort_keys=True),
        voter_signature_hex=voter_signature_hex,
        timestamp=timestamp,
    )
    session.add(block)

    assert isinstance(block, BulletinBlockModel) and block.index == index, "block deve corresponder ao index informado."
    return block


def get_all_blocks(session: Session) -> list[BulletinBlockModel]:
    """Recupera todos os blocos do quadro de avisos ordenados por ``index``.

    Args:
        session (Session): Sessão ativa do SQLAlchemy.
            Precondition: ``isinstance(session, Session)``.

    Returns:
        list[BulletinBlockModel]: Lista ordenada de blocos do quadro de avisos.
            Postcondition: ``isinstance(result, list)``.
    """
    assert isinstance(session, Session), "session deve ser uma Session."

    result = session.query(BulletinBlockModel).order_by(BulletinBlockModel.index).all()

    assert isinstance(result, list), "result deve ser uma lista."
    return result


__all__ = [
    "Base",
    "ElectionMetaModel",
    "VoterModel",
    "AuthorityModel",
    "BulletinBlockModel",
    "ReceiptModel",
    "TallyResultModel",
    "get_engine",
    "get_session_factory",
    "get_db_session",
    "init_db",
    "drop_db",
    "save_voter",
    "get_voter",
    "mark_voter_voted",
    "save_authority",
    "get_authorities",
    "save_bulletin_block",
    "get_all_blocks",
]
