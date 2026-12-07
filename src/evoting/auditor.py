"""Módulo 5: Motor de Auditoria Independente Zero-Trust.

Implementação completa dos esquemas de relatório de auditoria, orquestração
de execução e verificações criptográficas independentes sem chaves privadas.
Atribuído a: Integrante 5 (Dev E)
"""

import hashlib
import json
from dataclasses import asdict, dataclass, field
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from evoting.config.params import GENESIS_PREVIOUS_HASH, MODP_2048_G, MODP_2048_P
from evoting.crypto.dkg import combine_decryption_shares_and_recover
from evoting.crypto.elgamal import EncryptedVote


@dataclass
class AuditCheckItem:
    """Resultado individual de uma etapa de auditoria.

    Attributes:
        name (str): Nome da verificação executada.
        passed (bool): Indica se a verificação foi aprovada.
        details (str): Detalhes descritivos do resultado.
        error (str | None): Mensagem de erro opcional em caso de falha.
    """

    name: str
    passed: bool
    details: str
    error: str | None = None


@dataclass
class AuditReport:
    """Relatório completo da auditoria eleitoral contendo todas as fases de verificação.

    Attributes:
        election_id (str): Identificador do pleito auditado.
        overall_passed (bool): Resultado global da auditoria.
        checks (list[AuditCheckItem]): Lista de verificações individuais realizadas.
        recomputed_tallies (dict[str, int]): Totais recalculados por candidato.
    """

    election_id: str
    overall_passed: bool = False
    checks: list[AuditCheckItem] = field(default_factory=list)
    recomputed_tallies: dict[str, int] = field(default_factory=dict)

    def add_check(self, name: str, passed: bool, details: str, error: str | None = None) -> None:
        """Adiciona um resultado de verificação ao relatório.

        Args:
            name (str): Nome da verificação.
                Precondition: ``isinstance(name, str) and len(name) > 0``.
            passed (bool): Indica se passou na verificação.
                Precondition: ``isinstance(passed, bool)``.
            details (str): Descrição detalhada do resultado.
                Precondition: ``isinstance(details, str)``.
            error (str | None, optional): Mensagem de erro associada.
                Precondition: ``error is None or isinstance(error, str)``.
        """
        assert isinstance(name, str) and len(name) > 0, "name deve ser uma string não vazia."
        assert isinstance(passed, bool), "passed deve ser um booleano."
        assert isinstance(details, str), "details deve ser uma string."
        assert error is None or isinstance(error, str), "error deve ser None ou string."

        self.checks.append(AuditCheckItem(name=name, passed=passed, details=details, error=error))

    def evaluate_overall(self) -> bool:
        """Calcula a validade global da eleição (todas as verificações devem passar).

        Returns:
            bool: ``True`` se houver verificações e todas tiverem passado.
                Postcondition: ``isinstance(result, bool)``.
        """
        self.overall_passed = len(self.checks) > 0 and all(c.passed for c in self.checks)
        assert isinstance(self.overall_passed, bool), "overall_passed deve ser um booleano."
        return self.overall_passed

    def to_dict(self) -> dict[str, Any]:
        """Converte o relatório para formato de dicionário.

        Returns:
            dict[str, Any]: Dicionário serializado do relatório.
                Postcondition: ``isinstance(result, dict) and "election_id" in result``.
        """
        result = asdict(self)
        assert isinstance(result, dict) and "election_id" in result, (
            "result deve ser um dicionário contendo election_id."
        )
        return result

    def to_json(self) -> str:
        """Exporta o relatório para string JSON formatada.

        Returns:
            str: JSON formatado do relatório de auditoria.
                Postcondition: ``isinstance(result, str) and len(result) > 0``.
        """
        result = json.dumps(self.to_dict(), indent=2)
        assert isinstance(result, str) and len(result) > 0, "result deve ser uma string JSON não vazia."
        return result


class ElectionAuditor:
    """Auditor independente zero-trust que verifica registros públicos sem chaves privadas.

    Args:
        bulletin_blocks (list[dict[str, Any]]): Blocos do quadro de avisos em formato de dicionário.
            Precondition: ``isinstance(bulletin_blocks, list)``.
        voter_registry (dict[str, rsa.RSAPublicKey]): Mapa de ``voter_id`` para chave pública RSA.
            Precondition: ``isinstance(voter_registry, dict)``.
        p (int, optional): Módulo primo (padrão ``MODP_2048_P``).
            Precondition: ``isinstance(p, int) and p >= 5``.
        g (int, optional): Gerador do grupo (padrão ``MODP_2048_G``).
            Precondition: ``isinstance(g, int) and 1 < g < p``.
    """

    def __init__(
        self,
        bulletin_blocks: list[dict[str, Any]],
        voter_registry: dict[str, rsa.RSAPublicKey],
        p: int = MODP_2048_P,
        g: int = MODP_2048_G,
    ) -> None:
        assert isinstance(bulletin_blocks, list), "bulletin_blocks deve ser uma lista."
        assert isinstance(voter_registry, dict), "voter_registry deve ser um dicionário."
        assert isinstance(p, int) and p >= 5, "p deve ser um inteiro >= 5."
        assert isinstance(g, int) and 1 < g < p, "g deve ser um inteiro no intervalo (1, p)."

        self.blocks = bulletin_blocks
        self.voter_registry = voter_registry
        self.p = p
        self.g = g

    @staticmethod
    def _canonicalize_json(payload: dict[str, Any]) -> bytes:
        """Equivalente a ``evoting.crypto.rsa.canonicalize_payload`` (DevA).

        Args:
            payload (dict[str, Any]): Dicionário a ser canonicalizado.
                Precondition: ``isinstance(payload, dict)``.

        Returns:
            bytes: Bytes UTF-8 canônicos com chaves ordenadas.
                Postcondition: ``isinstance(result, bytes) and len(result) > 0``.
        """
        assert isinstance(payload, dict), "payload deve ser um dicionário."

        result = json.dumps(
            payload,  # ballot_data
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")

        assert isinstance(result, bytes) and len(result) > 0, "result deve ser bytes não vazios."
        return result

    @classmethod
    def _recompute_block_hash(cls, block: dict[str, Any]) -> str:
        """Equivalente a ``evoting.bulletin_board.compute_block_hash`` (DevD).

        Args:
            block (dict[str, Any]): Dicionário representando um bloco do quadro de avisos.
                Precondition: ``isinstance(block, dict)``.

        Returns:
            str: Hash SHA-256 recalculado em hexadecimal.
                Postcondition: ``isinstance(result, str) and len(result) == 64``.
        """
        assert isinstance(block, dict), "block deve ser um dicionário."

        canonical_ballot_bytes = cls._canonicalize_json(block["ballot_data"])
        canonical_ballot_str = canonical_ballot_bytes.decode("utf-8")

        composite_payload = json.dumps(
            [
                block["previous_hash"],
                block["index"],
                block["voter_id"],
                canonical_ballot_str,
                block["voter_signature_hex"],
                block["timestamp"],
            ],
            separators=(",", ":"),
        ).encode("utf-8")
        result = hashlib.sha256(composite_payload).hexdigest()

        assert isinstance(result, str) and len(result) == 64, "result deve ser um hash SHA-256 de 64 caracteres."
        return result

    @staticmethod
    def _recover_tally_fallback(
        tally_cipher: EncryptedVote,
        shares: list[int],
        p: int,
        g: int,
        max_votes: int,
    ) -> int:
        """Equivalente a ``evoting.crypto.dkg.combine_decryption_shares_and_recover`` (DevC).

        Args:
            tally_cipher (EncryptedVote): Texto cifrado agregado da apuração.
                Precondition: ``isinstance(tally_cipher, EncryptedVote)``.
            shares (list[int]): Lista de parcelas de decifragem parcial.
                Precondition: ``isinstance(shares, list) and len(shares) > 0``.
            p (int): Módulo primo ``p``.
                Precondition: ``isinstance(p, int) and p > 1``.
            g (int): Gerador ``g``.
                Precondition: ``isinstance(g, int) and 1 < g < p``.
            max_votes (int): Limite máximo de votos para busca do logaritmo discreto.
                Precondition: ``isinstance(max_votes, int) and max_votes >= 0``.

        Returns:
            int: Quantidade de votos recuperada.
                Postcondition: ``isinstance(result, int) and 0 <= result <= max_votes``.

        Raises:
            ValueError: Se o logaritmo discreto não for encontrado em ``[0, max_votes]``.
        """
        assert isinstance(tally_cipher, EncryptedVote), "tally_cipher deve ser um EncryptedVote."
        assert isinstance(shares, list) and len(shares) > 0, "shares deve ser uma lista não vazia."
        assert isinstance(p, int) and p > 1, "p deve ser um inteiro maior que 1."
        assert isinstance(g, int) and 1 < g < p, "g deve ser um inteiro no intervalo (1, p)."
        assert isinstance(max_votes, int) and max_votes >= 0, "max_votes deve ser um inteiro não negativo."

        combined_share = 1
        for share in shares:
            combined_share = (combined_share * int(share)) % p

        share_inverse = pow(combined_share, -1, p)
        encoded_tally = (tally_cipher.c2 * share_inverse) % p

        current_power = 1
        for v in range(max_votes + 1):
            if current_power == encoded_tally:
                assert isinstance(v, int) and 0 <= v <= max_votes, "v deve estar no intervalo [0, max_votes]."
                return v
            current_power = (current_power * g) % p

        raise ValueError(f"Logaritmo discreto não encontrado em [0, {max_votes}].")

    def audit_hash_chain_integrity(self) -> AuditCheckItem:
        """Verifica se a cadeia de hashes do quadro de avisos está íntegra e inalterada.

        Returns:
            AuditCheckItem: Resultado da verificação da cadeia de hashes.
                Postcondition: ``isinstance(result, AuditCheckItem)``.
        """
        if not self.blocks:
            return AuditCheckItem(
                name="Integridade da Cadeia de Hashes",
                passed=False,
                details="O quadro de avisos está vazio ou não existe",
            )

        try:
            for expected_index, block in enumerate(self.blocks):
                if block["index"] != expected_index:
                    return AuditCheckItem(
                        name="Integridade da Cadeia de Hashes",
                        passed=False,
                        details=(
                            f"O índice do bloco {block['index']} não corresponde à posição esperada {expected_index}"
                        ),
                    )

                if expected_index == 0:
                    if block["previous_hash"] != GENESIS_PREVIOUS_HASH:
                        return AuditCheckItem(
                            name="Integridade da Cadeia de Hashes",
                            passed=False,
                            details="O previous_hash do bloco Gênesis não corresponde a GENESIS_PREVIOUS_HASH.",
                        )

                else:
                    previous_block = self.blocks[expected_index - 1]
                    if block["previous_hash"] != previous_block["block_hash"]:
                        return AuditCheckItem(
                            name="Integridade da Cadeia de Hashes",
                            passed=False,
                            details=(
                                f"O previous_hash do bloco {expected_index} não corresponde ao "
                                f"block_hash do bloco {expected_index - 1}."
                            ),
                        )

                recomputed_hash = self._recompute_block_hash(block)
                if block["block_hash"] != recomputed_hash:
                    return AuditCheckItem(
                        name="Integridade da Cadeia de Hashes",
                        passed=False,
                        details=(f"Block {block['index']} hash does not match recomputed SHA-256 digest."),
                    )
        except KeyError as e:
            return AuditCheckItem(
                name="Integridade da Cadeia de Hashes",
                passed=False,
                details="Bloco malformado sem campo obrigatório",
                error=f"Chave ausente: {e}",
            )

        result = AuditCheckItem(
            name="Integridade da Cadeia de Hashes",
            passed=True,
            details=f"Integridade da cadeia verificada em {len(self.blocks)} bloco(s)",
        )
        assert isinstance(result, AuditCheckItem), "result deve ser um AuditCheckItem."
        return result

    def audit_voter_signatures_and_unicity(self) -> AuditCheckItem:
        """Verifica se cada cédula depositada possui assinatura RSA válida e sem voto duplo.

        Returns:
            AuditCheckItem: Resultado da verificação de assinaturas e unicidade.
                Postcondition: ``isinstance(result, AuditCheckItem)``.
        """
        if not self.voter_registry:
            return AuditCheckItem(
                name="Assinaturas de Eleitores e Unicidade",
                passed=False,
                details="O registro de eleitores está vazio ou não existe.",
            )

        seen_voters: set[str] = set()
        verified_ballots = 0

        try:
            for block in self.blocks:
                voter_id = block["voter_id"]

                # bloco Gênesis
                if block.get("index") == 0 or voter_id == "SYSTEM_GENESIS":
                    continue

                # Cada voter_id da cédula deve existir em voter_registry.
                if voter_id not in self.voter_registry:
                    return AuditCheckItem(
                        name="Assinaturas de Eleitores e Unicidade",
                        passed=False,
                        details=(f"Voter '{voter_id}' in block {block['index']} is not registered"),
                    )

                # Nenhum voter_id pode aparecer mais de uma vez fora do bloco Gênesis
                if voter_id in seen_voters:
                    return AuditCheckItem(
                        name="Assinaturas de Eleitores e Unicidade",
                        passed=False,
                        details=(f"Double voting detected for voter '{voter_id}' in block {block['index']}"),
                    )

                voters_signature_hex = block["voter_signature_hex"]

                try:
                    sig_hex_to_bytes = bytes.fromhex(voters_signature_hex)
                except ValueError as e:
                    return AuditCheckItem(
                        name="Assinaturas de Eleitores e Unicidade",
                        passed=False,
                        details=(
                            f"Hexadecimal de assinatura inválido no bloco {block['index']} para o eleitor '{voter_id}'"
                        ),
                        error=f"Erro de valor: {str(e)}",
                    )

                # A assinatura RSA-PSS deve ser válida sobre o dicionário canônico da cédula
                canonical_ballot = self._canonicalize_json(block["ballot_data"])
                public_key = self.voter_registry[voter_id]

                try:
                    public_key.verify(
                        signature=sig_hex_to_bytes,
                        data=canonical_ballot,
                        padding=padding.PSS(
                            mgf=padding.MGF1(hashes.SHA256()),
                            salt_length=padding.PSS.MAX_LENGTH,
                        ),
                        algorithm=hashes.SHA256(),
                    )
                except InvalidSignature:
                    return AuditCheckItem(
                        name="Assinaturas de Eleitores e Unicidade",
                        passed=False,
                        details=(f"Invalid RSA signature in block {block['index']} for voter '{voter_id}'"),
                    )

                seen_voters.add(voter_id)
                verified_ballots += 1

        except KeyError as e:
            return AuditCheckItem(
                name="Assinaturas de Eleitores e Unicidade",
                passed=False,
                details="Bloco malformado sem campo obrigatório",
                error=f"Chave ausente: {e}",
            )

        result = AuditCheckItem(
            name="Assinaturas de Eleitores e Unicidade",
            passed=True,
            details=(
                f"Verificadas {verified_ballots} assinatura(s) de cédula e unicidade "
                f"entre {len(seen_voters)} eleitor(es)."
            ),
        )
        assert isinstance(result, AuditCheckItem), "result deve ser um AuditCheckItem."
        return result

    def audit_homomorphic_tally_aggregation(
        self,
        candidates: list[str],
    ) -> dict[str, EncryptedVote]:
        """Recalcula o produto homomórfico ``C1_total`` e ``C2_total`` para todos os candidatos.

        Args:
            candidates (list[str]): Lista de nomes dos candidatos.
                Precondition: ``isinstance(candidates, list)``.

        Returns:
            dict[str, EncryptedVote]: Mapeamento de candidato para o texto cifrado agregado.
                Postcondition: ``isinstance(result, dict)``.
        """
        assert isinstance(candidates, list), "candidates deve ser uma lista."

        if not candidates:
            return {}

        # Inicializa prod_c1 e prod_c2 para cada candidato
        prod_c1: dict[str, int] = {candidate: 1 for candidate in candidates}
        prod_c2: dict[str, int] = {candidate: 1 for candidate in candidates}

        # Para cada bloco não-Gênesis, multiplica os textos cifrados módulo p
        for block in self.blocks:
            # pular o bloco de gênesis
            if block.get("index") == 0 or block.get("voter_id") == "SYSTEM_GENESIS":
                continue

            ballot_data = block["ballot_data"]
            candidate_entries = ballot_data.get("votes", ballot_data)

            for candidate in candidates:
                raw_cipher = candidate_entries[candidate]
                if isinstance(raw_cipher, EncryptedVote):
                    c1, c2 = raw_cipher.c1, raw_cipher.c2
                else:
                    c1, c2 = int(raw_cipher["c1"]), int(raw_cipher["c2"])

                prod_c1[candidate] = (prod_c1[candidate] * c1) % self.p
                prod_c2[candidate] = (prod_c2[candidate] * c2) % self.p

        result = {candidate: EncryptedVote(c1=prod_c1[candidate], c2=prod_c2[candidate]) for candidate in candidates}
        assert isinstance(result, dict), "result deve ser um dicionário."
        return result

    def audit_decryption_shares_and_results(
        self,
        tally_ciphers: dict[str, EncryptedVote],
        candidate_shares: dict[str, list[int]],
        announced_results: dict[str, int],
    ) -> AuditCheckItem:
        """Verifica se a combinação das parcelas de decifragem reproduz os resultados anunciados.

        Args:
            tally_ciphers (dict[str, EncryptedVote]): Textos cifrados agregados por candidato.
                Precondition: ``isinstance(tally_ciphers, dict)``.
            candidate_shares (dict[str, list[int]]): Parcelas de decifragem por candidato.
                Precondition: ``isinstance(candidate_shares, dict)``.
            announced_results (dict[str, int]): Resultados anunciados por candidato.
                Precondition: ``isinstance(announced_results, dict)``.

        Returns:
            AuditCheckItem: Resultado da verificação da apuração homomórfica e decifragem.
                Postcondition: ``isinstance(result, AuditCheckItem)``.
        """
        assert isinstance(tally_ciphers, dict), "tally_ciphers deve ser um dicionário."
        assert isinstance(candidate_shares, dict), "candidate_shares deve ser um dicionário."
        assert isinstance(announced_results, dict), "announced_results deve ser um dicionário."

        if not tally_ciphers:
            return AuditCheckItem(
                name="Apuração Homomórfica e Decifragem",
                passed=False,
                details="Nenhum texto cifrado agregado fornecido para verificação",
            )

        # Checando que o máximo de votos = 1 por eleitor
        max_votes = sum(
            1 for block in self.blocks if not (block.get("index") == 0 or block.get("voter_id") == "SYSTEM_GENESIS")
        )

        try:
            for candidate, total_cipher in tally_ciphers.items():
                if candidate not in candidate_shares or candidate not in announced_results:
                    return AuditCheckItem(
                        name="Apuração Homomórfica e Decifragem",
                        passed=False,
                        details=(
                            f"Parcelas de decifragem ou resultado anunciado ausentes para o candidato '{candidate}'"
                        ),
                    )

                shares = candidate_shares[candidate]
                if not shares:
                    return AuditCheckItem(
                        name="Apuração Homomórfica e Decifragem",
                        passed=False,
                        details=f"Lista de parcelas de decifragem vazia para o candidato '{candidate}'",
                    )

                # Para cada candidato, combina as parcelas usando combine_decryption_shares_and_recover
                try:
                    recovered_votes = combine_decryption_shares_and_recover(
                        total_cipher, shares, self.p, self.g, max_votes
                    )

                except NotImplementedError:
                    recovered_votes = self._recover_tally_fallback(
                        tally_cipher=total_cipher,
                        shares=shares,
                        p=self.p,
                        g=self.g,
                        max_votes=max_votes,
                    )

                # Compara o total recuperado com announced_results[candidate]
                if recovered_votes != announced_results[candidate]:
                    return AuditCheckItem(
                        name="Apuração Homomórfica e Decifragem",
                        passed=False,
                        details=(
                            f"Tally mismatch for '{candidate}': auditor recovered "
                            f"{recovered_votes}, but announced result is "
                            f"{announced_results[candidate]}."
                        ),
                    )

        except (KeyError, ValueError) as e:
            return AuditCheckItem(
                name="Apuração Homomórfica e Decifragem",
                passed=False,
                details="Falha na verificação das parcelas de decifragem ou recuperação do logaritmo discreto.",
                error=f"{str(e)}",
            )

        result = AuditCheckItem(
            name="Apuração Homomórfica e Decifragem",
            passed=True,
            details=(
                f"Apurações homomórficas recalculadas e parcelas de decifragem conferem com os "
                f"resultados anunciados para todos os {len(tally_ciphers)} candidato(s)."
            ),
        )
        assert isinstance(result, AuditCheckItem), "result deve ser um AuditCheckItem."
        return result

    def run_full_audit(
        self,
        candidates: list[str],
        candidate_shares: dict[str, list[int]],
        announced_results: dict[str, int],
        election_id: str = "election_2026",
    ) -> AuditReport:
        """Executa a suíte completa de auditoria independente zero-trust.

        Args:
            candidates (list[str]): Lista de nomes dos candidatos.
                Precondition: ``isinstance(candidates, list)``.
            candidate_shares (dict[str, list[int]]): Parcelas de decifragem por candidato.
                Precondition: ``isinstance(candidate_shares, dict)``.
            announced_results (dict[str, int]): Resultados anunciados por candidato.
                Precondition: ``isinstance(announced_results, dict)``.
            election_id (str, optional): Identificador da eleição (padrão ``"election_2026"``).
                Precondition: ``isinstance(election_id, str) and len(election_id) > 0``.

        Returns:
            AuditReport: Relatório completo da auditoria executada.
                Postcondition: ``isinstance(result, AuditReport) and result.election_id == election_id``.
        """
        assert isinstance(candidates, list), "candidates deve ser uma lista."
        assert isinstance(candidate_shares, dict), "candidate_shares deve ser um dicionário."
        assert isinstance(announced_results, dict), "announced_results deve ser um dicionário."
        assert isinstance(election_id, str) and len(election_id) > 0, "election_id deve ser uma string não vazia."

        report = AuditReport(election_id=election_id)

        try:
            c1 = self.audit_hash_chain_integrity()
            report.checks.append(c1)
        except NotImplementedError as e:
            report.add_check("Integridade da Cadeia de Hashes", False, "Stub não implementado", str(e))

        try:
            c2 = self.audit_voter_signatures_and_unicity()
            report.checks.append(c2)
        except NotImplementedError as e:
            report.add_check("Assinaturas de Eleitores e Unicidade", False, "Stub não implementado", str(e))

        try:
            tally_ciphers = self.audit_homomorphic_tally_aggregation(candidates)
            c3 = self.audit_decryption_shares_and_results(tally_ciphers, candidate_shares, announced_results)
            report.checks.append(c3)

            if c3.passed:
                report.recomputed_tallies = dict(announced_results)

        except NotImplementedError as e:
            report.add_check("Apuração Homomórfica e Decifragem", False, "Stub não implementado", str(e))

        report.evaluate_overall()
        assert isinstance(report, AuditReport) and report.election_id == election_id, (
            "report deve corresponder ao election_id informado."
        )
        return report


__all__ = [
    "AuditCheckItem",
    "AuditReport",
    "ElectionAuditor",
]
