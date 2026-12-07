"""Módulo 1: Identidade do Eleitor e Entidade de Registro.

Implementação completa dos modelos de dados do eleitor, registro, serialização
DTO e ganchos de persistência integrados às primitivas de assinatura RSA.
Atribuído a: Integrante 1 (Dev A)
"""

from dataclasses import dataclass
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from evoting.crypto.rsa import (
    generate_voter_rsa_keypair,
    sign_ballot_payload,
)
from evoting.storage.database import get_db_session, save_voter


@dataclass
class VoterRegistrationDTO:
    """Objeto de Transferência de Dados (DTO) representando um eleitor registrado.

    Attributes:
        voter_id (str): Identificador único do eleitor.
        public_key_pem (str): Chave pública RSA em formato PEM.
        has_voted (bool): Indica se o eleitor já depositou seu voto.
    """

    voter_id: str
    public_key_pem: str
    has_voted: bool = False

    def to_dict(self) -> dict[str, Any]:
        """Converte o DTO para representação em dicionário.

        Returns:
            dict[str, Any]: Dicionário com ``voter_id``, ``public_key_pem`` e ``has_voted``.
                Postcondition: ``isinstance(result, dict) and "voter_id" in result``.
        """
        result = {
            "voter_id": self.voter_id,
            "public_key_pem": self.public_key_pem,
            "has_voted": self.has_voted,
        }
        assert isinstance(result, dict) and "voter_id" in result, "result deve ser um dicionário contendo voter_id."
        return result


class Voter:
    """Representa um eleitor participante no sistema de votação eletrônica.

    Gerencia o par de chaves RSA do eleitor, assinatura de cédulas e persistência
    de registro no banco de dados.

    Args:
        voter_id (str): Identificador único do eleitor (ex.: ``voter_001``).
            Precondition: ``isinstance(voter_id, str) and len(voter_id) > 0``.
        generate_keys (bool, optional): Se deve gerar um par de chaves RSA na instanciação.
            Precondition: ``isinstance(generate_keys, bool)``.
    """

    def __init__(self, voter_id: str, generate_keys: bool = True) -> None:
        assert isinstance(voter_id, str) and len(voter_id) > 0, "voter_id deve ser uma string não vazia."
        assert isinstance(generate_keys, bool), "generate_keys deve ser um booleano."

        self.voter_id: str = voter_id
        self._private_key: rsa.RSAPrivateKey | None = None
        self._public_key: rsa.RSAPublicKey | None = None
        self.public_key_pem: str = ""

        if generate_keys:
            self._setup_keys()

    def _setup_keys(self) -> None:
        """Inicializa o par de chaves RSA para o eleitor."""
        try:
            self._private_key, self._public_key = generate_voter_rsa_keypair()
            self.public_key_pem = self._export_public_key_pem()
        except NotImplementedError:
            # Fallback pedagógico caso a geração de chaves RSA ainda não esteja implementada
            self._private_key = None
            self._public_key = None
            self.public_key_pem = f"PENDING_RSA_IMPLEMENTATION_FOR_{self.voter_id}"

    @property
    def private_key(self) -> rsa.RSAPrivateKey | None:
        """Acessa a chave privada de assinatura do eleitor."""
        return self._private_key

    @property
    def public_key(self) -> rsa.RSAPublicKey | None:
        """Acessa a chave pública de verificação do eleitor."""
        return self._public_key

    def _export_public_key_pem(self) -> str:
        """Exporta a chave pública RSA para o formato padrão PEM.

        Returns:
            str: Chave pública em formato PEM ou string vazia se ausente.
                Postcondition: ``isinstance(result, str)``.
        """
        if self._public_key is None:
            result = ""
        else:
            pem_bytes = self._public_key.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )
            result = pem_bytes.decode("utf-8")

        assert isinstance(result, str), "result deve ser uma string."
        return result

    def sign_ballot(self, ballot_payload: dict[str, Any]) -> bytes:
        """Assina digitalmente um payload de cédula cifrada.

        Args:
            ballot_payload (dict[str, Any]): Conteúdo da cédula a ser assinado.
                Precondition: ``isinstance(ballot_payload, dict)``.

        Returns:
            bytes: Bytes da assinatura RSA-PSS.
                Postcondition: ``isinstance(result, bytes) and len(result) > 0``.

        Raises:
            NotImplementedError: Se o eleitor não possuir chave privada configurada.
        """
        assert isinstance(ballot_payload, dict), "ballot_payload deve ser um dicionário."

        if self._private_key is None:
            raise NotImplementedError(
                f"O eleitor {self.voter_id} não possui chave privada. Implemente "
                "generate_voter_rsa_keypair e sign_ballot_payload no Módulo 1."
            )
        result = sign_ballot_payload(self._private_key, ballot_payload)
        assert isinstance(result, bytes) and len(result) > 0, "result deve ser bytes não vazios."
        return result

    def persist_registration(self, db_path: str | None = None) -> VoterRegistrationDTO:
        """Salva as credenciais de registro do eleitor no banco de dados da eleição.

        Args:
            db_path (str | None, optional): Caminho do banco SQLite (opcional).
                Precondition: ``db_path is None or (isinstance(db_path, str) and len(db_path) > 0)``.

        Returns:
            VoterRegistrationDTO: DTO com os dados de registro persistidos.
                Postcondition: ``isinstance(result, VoterRegistrationDTO) and result.voter_id == self.voter_id``.
        """
        assert db_path is None or (isinstance(db_path, str) and len(db_path) > 0), (
            "db_path deve ser None ou uma string não vazia."
        )

        dto = VoterRegistrationDTO(
            voter_id=self.voter_id,
            public_key_pem=self.public_key_pem,
            has_voted=False,
        )
        if db_path:
            with get_db_session(db_path) as session:
                save_voter(session, self.voter_id, self.public_key_pem)

        assert isinstance(dto, VoterRegistrationDTO) and dto.voter_id == self.voter_id, (
            "dto deve corresponder ao voter_id do eleitor."
        )
        return dto

    def __repr__(self) -> str:
        return f"<Voter id='{self.voter_id}' has_keys={self._private_key is not None}>"


__all__ = [
    "Voter",
    "VoterRegistrationDTO",
]
