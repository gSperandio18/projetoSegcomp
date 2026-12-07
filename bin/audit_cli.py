#!/usr/bin/env python3
"""Módulo 5: CLI Autônoma de Auditoria Independente.

CLI verificadora zero-trust que executa verificações criptográficas sobre registros
públicos da eleição:
  - Continuidade da cadeia de hashes do livro-razão e detecção de adulteração
  - Assinaturas digitais RSA de eleitores e garantia de unicidade
  - Recálculo da apuração por produto homomórfico
  - Consistência das parcelas de decifragem por limiar
"""

import argparse
import hashlib
import json
import os
import sys
from typing import Any

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from evoting.auditor import AuditReport, ElectionAuditor
from evoting.config.params import (
    DEFAULT_DATABASE_PATH,
    GENESIS_PREVIOUS_HASH,
    MODP_2048_G,
    MODP_2048_P,
)
from evoting.storage.database import get_all_blocks, get_db_session


def format_table_row(col1: str, col2: str, col3: str, width: int = 74) -> str:
    """Formata três colunas dentro de uma tabela de largura fixa na CLI.

    Args:
        col1 (str): Texto da primeira coluna (etapa de verificação).
            Precondition: ``isinstance(col1, str)``.
        col2 (str): Texto da segunda coluna (status).
            Precondition: ``isinstance(col2, str)``.
        col3 (str): Texto da terceira coluna (resumo dos detalhes).
            Precondition: ``isinstance(col3, str)``.
        width (int, optional): Largura total da linha (padrão ``74``).
            Precondition: ``isinstance(width, int) and width >= 50``.

    Returns:
        str: Linha formatada com separadores verticais.
            Postcondition: ``isinstance(result, str) and len(result) > 0``.
    """
    assert isinstance(col1, str), "col1 deve ser uma string."
    assert isinstance(col2, str), "col2 deve ser uma string."
    assert isinstance(col3, str), "col3 deve ser uma string."
    assert isinstance(width, int) and width >= 50, "width deve ser um inteiro >= 50."

    c1 = col1.ljust(34)
    c2 = col2.center(12)
    c3 = col3.ljust(width - 50)
    result = f"| {c1} | {c2} | {c3} |"

    assert isinstance(result, str) and len(result) > 0, "result deve ser uma string não vazia."
    return result


def print_audit_report(report: AuditReport, verbose: bool = False) -> None:
    """Renderiza um relatório estruturado em texto ANSI na saída padrão.

    Args:
        report (AuditReport): Relatório de auditoria completo a ser exibido.
            Precondition: ``isinstance(report, AuditReport)``.
        verbose (bool, optional): Se deve imprimir detalhes completos e erros.
            Precondition: ``isinstance(verbose, bool)``.
    """
    assert isinstance(report, AuditReport), "report deve ser um AuditReport."
    assert isinstance(verbose, bool), "verbose deve ser um booleano."

    border = "=" * 76
    sub_border = "-" * 76

    print(f"\n{border}")
    print(f"  RELATÓRIO DE AUDITORIA INDEPENDENTE ZERO-TRUST: {report.election_id}")
    print(f"{border}")
    print(format_table_row("ETAPA DE VERIFICAÇÃO", "STATUS", "DETALHES", 74))
    print(sub_border)

    for item in report.checks:
        status_str = "[ OK ]" if item.passed else "[ FALHA ]"
        summary = item.details if len(item.details) <= 24 else f"{item.details[:21]}..."
        print(format_table_row(item.name, status_str, summary))
        if verbose:
            print(f"    -> Detalhes completos: {item.details}")
            if item.error:
                print(f"    -> Erro: {item.error}")

    if report.recomputed_tallies:
        print(sub_border)
        tallies_str = ", ".join(f"{k} = {v}" for k, v in report.recomputed_tallies.items())
        print(f"  APURAÇÃO VERIFICADA: {tallies_str}")

    print(sub_border)
    verdict = (
        "VERIFICADO (AUTÊNTICO)" if report.overall_passed else "REJEITADO (ADULTERAÇÃO OU PROVA INVÁLIDA DETECTADA)"
    )
    print(f"  VEREDITO GERAL DA AUDITORIA: {verdict}")
    print(f"{border}\n")


def _build_demo_election() -> tuple[
    list[dict[str, Any]],
    dict[str, rsa.RSAPublicKey],
    list[str],
    dict[str, list[int]],
    dict[str, int],
]:
    """Constrói um conjunto de dados de demonstração autocontido com 3 eleitores e 3 autoridades.

    Returns:
        tuple: Tupla ``(blocks, voter_registry, candidates, candidate_shares, announced_results)``.
            Postcondition: ``isinstance(result, tuple) and len(result) == 5``.
    """
    p, g = MODP_2048_P, MODP_2048_G
    authority_secrets = [101, 202, 303]
    joint_h = 1
    for x_i in authority_secrets:
        joint_h = (joint_h * pow(g, x_i, p)) % p

    def canon(payload: dict[str, Any]) -> bytes:
        return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")

    def block_hash(prev_h: str, idx: int, vid: str, ballot: dict[str, Any], sig_hex: str, ts: str) -> str:
        comp = json.dumps(
            [prev_h, idx, vid, canon(ballot).decode("utf-8"), sig_hex, ts],
            separators=(",", ":"),
        ).encode("utf-8")
        return hashlib.sha256(comp).hexdigest()

    genesis_ballot: dict[str, Any] = {"genesis": True}
    genesis_ts = "2026-11-22T12:00:00Z"
    blocks: list[dict[str, Any]] = [
        {
            "index": 0,
            "previous_hash": GENESIS_PREVIOUS_HASH,
            "voter_id": "SYSTEM_GENESIS",
            "ballot_data": genesis_ballot,
            "voter_signature_hex": "",
            "timestamp": genesis_ts,
            "block_hash": block_hash(GENESIS_PREVIOUS_HASH, 0, "SYSTEM_GENESIS", genesis_ballot, "", genesis_ts),
        }
    ]

    voter_registry: dict[str, rsa.RSAPublicKey] = {}
    ballot_specs = [
        ("voter_001", {"Alice": 1, "Bob": 0}, 1001),
        ("voter_002", {"Alice": 1, "Bob": 0}, 2002),
        ("voter_003", {"Alice": 0, "Bob": 1}, 3003),
    ]

    for idx, (vid, choices, base_r) in enumerate(ballot_specs, start=1):
        priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        voter_registry[vid] = priv.public_key()

        ballot_data: dict[str, dict[str, int]] = {}
        for offset, (cand, vote_bit) in enumerate(choices.items()):
            r = base_r + offset
            ballot_data[cand] = {
                "c1": pow(g, r, p),
                "c2": (pow(g, vote_bit, p) * pow(joint_h, r, p)) % p,
            }

        sig_hex = priv.sign(
            canon(ballot_data),
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH,
            ),
            hashes.SHA256(),
        ).hex()

        ts = f"2026-11-22T12:0{idx}:00Z"
        prev_h = blocks[-1]["block_hash"]
        blocks.append(
            {
                "index": idx,
                "previous_hash": prev_h,
                "voter_id": vid,
                "ballot_data": ballot_data,
                "voter_signature_hex": sig_hex,
                "timestamp": ts,
                "block_hash": block_hash(prev_h, idx, vid, ballot_data, sig_hex, ts),
            }
        )

    candidates = ["Alice", "Bob"]
    candidate_shares: dict[str, list[int]] = {}
    for cand in candidates:
        c1_total = 1
        for blk in blocks[1:]:
            c1_total = (c1_total * blk["ballot_data"][cand]["c1"]) % p
        candidate_shares[cand] = [pow(c1_total, x_i, p) for x_i in authority_secrets]

    result = (blocks, voter_registry, candidates, candidate_shares, {"Alice": 2, "Bob": 1})
    assert isinstance(result, tuple) and len(result) == 5, "result deve ser uma tupla com 5 elementos."
    return result


def run_interactive_audit(
    json_path: str = "artifacts/interactive_election_data.json",
    verbose: bool = False,
) -> int:
    """Executa a auditoria zero-trust sobre o conjunto de dados da última sessão interativa.

    Args:
        json_path (str, optional): Caminho do arquivo JSON exportado pela sessão interativa.
            Precondition: ``isinstance(json_path, str) and len(json_path) > 0``.
        verbose (bool, optional): Se deve exibir detalhes completos na saída.
            Precondition: ``isinstance(verbose, bool)``.

    Returns:
        int: Código de saída (``0`` se aprovado, ``1`` caso contrário).
            Postcondition: ``result in (0, 1)``.
    """
    assert isinstance(json_path, str) and len(json_path) > 0, "json_path deve ser uma string não vazia."
    assert isinstance(verbose, bool), "verbose deve ser um booleano."

    if not os.path.exists(json_path) and os.path.exists("interactive_election_data.json"):
        json_path = "interactive_election_data.json"

    print(f"[*] Executando auditoria zero-trust no pacote da eleição interativa '{json_path}'...")
    if not os.path.exists(json_path):
        print(
            f"[!] Pacote de eleição interativa '{json_path}' não encontrado.\n"
            "    Execute 'make run-interactive' e conclua a votação primeiro."
        )
        return 1

    with open(json_path, encoding="utf-8") as f:
        data = json.load(f)

    blocks = data.get("blocks", [])
    candidates = data.get("candidates", [])
    raw_registry = data.get("voter_registry", {})
    candidate_shares = data.get("candidate_shares", {})
    announced_results = data.get("announced_results", {})
    election_id = data.get("election_id", "interactive_election")

    voter_registry: dict[str, rsa.RSAPublicKey] = {}
    for vid, pem_str in raw_registry.items():
        if pem_str and pem_str.startswith("-----BEGIN"):
            try:
                pubkey = serialization.load_pem_public_key(pem_str.encode("utf-8"))
                if isinstance(pubkey, rsa.RSAPublicKey):
                    voter_registry[vid] = pubkey
            except Exception:
                pass

    auditor = ElectionAuditor(
        bulletin_blocks=blocks,
        voter_registry=voter_registry,
        p=MODP_2048_P,
        g=MODP_2048_G,
    )

    report = auditor.run_full_audit(
        candidates=candidates,
        candidate_shares=candidate_shares,
        announced_results=announced_results,
        election_id=election_id,
    )

    print_audit_report(report, verbose=verbose)
    result = 0 if report.overall_passed else 1
    assert result in (0, 1), "result deve ser 0 ou 1."
    return result


def run_demo_audit(verbose: bool = False) -> int:
    """Executa o fluxo simulado de auditoria para demonstração e testes.

    Args:
        verbose (bool, optional): Se deve exibir detalhes completos na saída.
            Precondition: ``isinstance(verbose, bool)``.

    Returns:
        int: Código de saída (``0`` se aprovado, ``1`` caso contrário).
            Postcondition: ``result in (0, 1)``.
    """
    assert isinstance(verbose, bool), "verbose deve ser um booleano."

    print("[*] Executando fluxo simulado de auditoria zero-trust com dados de exemplo...")
    blocks, voters, candidates, shares, announced = _build_demo_election()

    auditor = ElectionAuditor(
        bulletin_blocks=blocks,
        voter_registry=voters,
        p=MODP_2048_P,
        g=MODP_2048_G,
    )

    report = auditor.run_full_audit(
        candidates=candidates,
        candidate_shares=shares,
        announced_results=announced,
        election_id="SEGCOMP_DEMO_2026",
    )

    print_audit_report(report, verbose=verbose)
    result = 0 if report.overall_passed else 1
    assert result in (0, 1), "result deve ser 0 ou 1."
    return result


def main() -> None:
    """Analisa os argumentos da linha de comando e executa a auditoria zero-trust."""
    parser = argparse.ArgumentParser(
        description="Auditor Independente Zero-Trust para o Sistema de Votação Eletrônica Verificável",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument(
        "--db-path",
        type=str,
        default=DEFAULT_DATABASE_PATH,
        help="Caminho para o banco de dados SQLite da eleição",
    )
    parser.add_argument(
        "--board-json",
        type=str,
        default=None,
        help="Caminho para o dump JSON exportado do quadro de avisos público",
    )
    parser.add_argument(
        "--export-report",
        type=str,
        default=None,
        help="Caminho para gravar o relatório de auditoria em JSON",
    )
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Executa a auditoria contra o conjunto de dados de simulação",
    )
    parser.add_argument(
        "--audit-interactive",
        "--audit_interactive",
        dest="audit_interactive",
        action="store_true",
        help="Executa a auditoria contra os dados da sessão interativa recente (artifacts/interactive_election_data.json)",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Imprime saídas detalhadas das verificações criptográficas",
    )

    args = parser.parse_args()

    if args.demo:
        sys.exit(run_demo_audit(verbose=args.verbose))

    if args.audit_interactive:
        target_path = args.board_json or "artifacts/interactive_election_data.json"
        sys.exit(run_interactive_audit(json_path=target_path, verbose=args.verbose))

    blocks_data: list[dict[str, Any]] = []

    if args.board_json and os.path.exists(args.board_json):
        with open(args.board_json, encoding="utf-8") as f:
            blocks_data = json.load(f)
    elif os.path.exists(args.db_path):
        with get_db_session(args.db_path) as session:
            db_blocks = get_all_blocks(session)
            blocks_data = [
                {
                    "index": b.index,
                    "previous_hash": b.previous_hash,
                    "block_hash": b.block_hash,
                    "voter_id": b.voter_id,
                    "ballot_data": (
                        json.loads(b.ballot_payload_json) if hasattr(b, "ballot_payload_json") else b.ballot_data
                    ),
                    "voter_signature_hex": b.voter_signature_hex,
                    "timestamp": b.timestamp,
                }
                for b in db_blocks
            ]
    else:
        print(f"[!] Nem o banco '{args.db_path}' nem o arquivo JSON foram encontrados. Execute com --demo para testar.")
        sys.exit(1)

    auditor = ElectionAuditor(
        bulletin_blocks=blocks_data,
        voter_registry={},
        p=MODP_2048_P,
        g=MODP_2048_G,
    )

    report = auditor.run_full_audit(
        candidates=["Alice", "Bob"],
        candidate_shares={},
        announced_results={},
        election_id="AUDIT_RUN",
    )

    print_audit_report(report, verbose=args.verbose)

    if args.export_report:
        with open(args.export_report, "w", encoding="utf-8") as f:
            f.write(report.to_json())
        print(f"[✓] Relatório de auditoria salvo em {args.export_report}")

    sys.exit(0 if report.overall_passed else 1)


if __name__ == "__main__":
    main()
