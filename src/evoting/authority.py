"""Módulo 3: Entidade de Autoridade Eleitoral e Orquestração.

Implementação completa dos metadados da autoridade, estado da cerimônia de chaves
e empacotamento das parcelas de decifragem parcial.
"""

from dataclasses import dataclass
from typing import Any

from evoting.config.params import MODP_2048_G, MODP_2048_P
from evoting.crypto.dkg import (
    compute_partial_decryption_share,
    generate_authority_keypair,
)
from evoting.crypto.elgamal import EncryptedVote
from evoting.storage.database import get_db_session, save_authority


@dataclass
class AuthorityDTO:
    """Objeto de Transferência de Dados (DTO) representando o registro público de uma autoridade.

    Attributes:
        authority_id (int): Identificador numérico único da autoridade.
        name (str): Nome legível da autoridade.
        public_key_h (str): Parcela da chave pública em formato hexadecimal.
    """

    authority_id: int
    name: str
    public_key_h: str

    def to_dict(self) -> dict[str, Any]:
        """Converte o DTO para representação em dicionário.

        Returns:
            dict[str, Any]: Dicionário com ``authority_id``, ``name`` e ``public_key_h``.
                Postcondition: ``isinstance(result, dict) and "authority_id" in result``.
        """
        result = {
            "authority_id": self.authority_id,
            "name": self.name,
            "public_key_h": self.public_key_h,
        }
        assert isinstance(result, dict) and "authority_id" in result, (
            "result deve ser um dicionário contendo authority_id."
        )
        return result


class ElectionAuthority:
    """Representa uma autoridade eleitoral independente detentora de uma parcela de chave privada.

    Args:
        authority_id (int): Identificador numérico único da autoridade (ex.: 1, 2, 3).
            Precondition: ``isinstance(authority_id, int)``.
        p (int, optional): Módulo primo (padrão ``MODP_2048_P``).
            Precondition: ``isinstance(p, int) and p >= 5``.
        g (int, optional): Gerador do grupo (padrão ``MODP_2048_G``).
            Precondition: ``isinstance(g, int) and 1 < g < p``.
        name (str | None, optional): Rótulo legível da autoridade.
            Precondition: ``name is None or (isinstance(name, str) and len(name) > 0)``.
        generate_keys (bool, optional): Se deve gerar o par de chaves na criação.
            Precondition: ``isinstance(generate_keys, bool)``.
    """

    def __init__(
        self,
        authority_id: int,
        p: int = MODP_2048_P,
        g: int = MODP_2048_G,
        name: str | None = None,
        generate_keys: bool = True,
    ) -> None:
        assert isinstance(authority_id, int), "authority_id deve ser um inteiro."
        assert isinstance(p, int) and p >= 5, "p deve ser um inteiro >= 5."
        assert isinstance(g, int) and 1 < g < p, "g deve ser um inteiro no intervalo (1, p)."
        assert name is None or (isinstance(name, str) and len(name) > 0), "name deve ser None ou uma string não vazia."
        assert isinstance(generate_keys, bool), "generate_keys deve ser um booleano."

        self.authority_id: int = authority_id
        self.p: int = p
        self.g: int = g
        self.name: str = name or f"Election_Trustee_{authority_id}"
        self._private_key_x: int | None = None
        self.public_key_h: int = 0

        if generate_keys:
            self._setup_keys()

    def _setup_keys(self) -> None:
        """Executa a etapa da cerimônia de chaves para obter parcelas privada e pública."""
        self._private_key_x, self.public_key_h = generate_authority_keypair(self.p, self.g)

    @property
    def private_key_x(self) -> int | None:
        """Acessa a parcela secreta ``x_i`` da autoridade."""
        return self._private_key_x

    def compute_decryption_share(self, tally_cipher: EncryptedVote) -> int:
        """Produz a parcela de decifragem parcial ``D_i = (C1)^(x_i) mod p`` para um texto cifrado.

        Args:
            tally_cipher (EncryptedVote): Texto cifrado agregado homomorficamente na apuração.
                Precondition: ``isinstance(tally_cipher, EncryptedVote)``.

        Returns:
            int: Parcela de decifragem parcial ``D_i``.
                Postcondition: ``isinstance(result, int) and 0 <= result < self.p``.
        """
        assert isinstance(tally_cipher, EncryptedVote), "tally_cipher deve ser um EncryptedVote."
        assert isinstance(self._private_key_x, int) and self._private_key_x > 0, (
            "A chave privada da autoridade deve estar inicializada."
        )

        result = compute_partial_decryption_share(tally_cipher, self._private_key_x, self.p)
        assert isinstance(result, int) and 0 <= result < self.p, "result deve estar no intervalo [0, p - 1]."
        return result

    def persist_authority(self, db_path: str | None = None) -> AuthorityDTO:
        """Persiste o registro público da autoridade no banco de dados da eleição.

        Args:
            db_path (str | None, optional): Caminho do banco SQLite (opcional).
                Precondition: ``db_path is None or (isinstance(db_path, str) and len(db_path) > 0)``.

        Returns:
            AuthorityDTO: DTO com os dados públicos da autoridade.
                Postcondition: ``isinstance(result, AuthorityDTO) and result.authority_id == self.authority_id``.
        """
        assert db_path is None or (isinstance(db_path, str) and len(db_path) > 0), (
            "db_path deve ser None ou uma string não vazia."
        )

        dto = AuthorityDTO(
            authority_id=self.authority_id,
            name=self.name,
            public_key_h=hex(self.public_key_h),
        )
        if db_path:
            with get_db_session(db_path) as session:
                save_authority(session, self.authority_id, self.name, hex(self.public_key_h))

        assert isinstance(dto, AuthorityDTO) and dto.authority_id == self.authority_id, (
            "dto deve corresponder ao authority_id da autoridade."
        )
        return dto

    def __repr__(self) -> str:
        return f"<ElectionAuthority id={self.authority_id} name='{self.name}'>"


__all__ = [
    "ElectionAuthority",
    "AuthorityDTO",
]
