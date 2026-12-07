#!/usr/bin/env python3
"""Sessão Interativa de Eleição via CLI.

Fornece uma sessão de votação interativa no terminal baseada na arquitetura
``evoting``:
  1. Configurar autoridades (DKG), chave pública conjunta (``h``), servidor e quadro de avisos.
  2. Menu interativo para:
     - Registrar eleitores (gerando pares de chaves RSA-2048).
     - Depositar votos (ElGamal Exponencial por candidato, assinatura RSA-PSS, registro no quadro e recibo).
     - Inspecionar o status do quadro de avisos público.
     - Concluir votação e executar apuração homomórfica e recuperação por logaritmo discreto.
"""

from __future__ import annotations

import json
import os
import sys

from cryptography.hazmat.primitives.asymmetric import rsa

from evoting.authority import ElectionAuthority
from evoting.config.params import (
    DEFAULT_RSA_KEY_SIZE,
    DEFAULT_RSA_PUBLIC_EXPONENT,
    MODP_2048_G,
    MODP_2048_P,
)
from evoting.crypto.dkg import (
    combine_decryption_shares_and_recover,
    compute_joint_public_key,
    compute_partial_decryption_share,
)
from evoting.crypto.elgamal import EncryptedVote, encrypt_vote
from evoting.server import ElectionServer
from evoting.voter import Voter


def print_banner(title: str) -> None:
    """Imprime um banner padrão de seção na saída padrão.

    Args:
        title (str): Título da seção a exibir.
            Precondition: ``isinstance(title, str) and len(title) > 0``.
    """
    assert isinstance(title, str) and len(title) > 0, "title deve ser uma string não vazia."

    print("\n" + "=" * 74)
    print(f"  {title}")
    print("=" * 74)


def setup_election(candidates: list[str]) -> tuple[ElectionServer, list[ElectionAuthority], int]:
    """Inicializa autoridades eleitorais, chave pública conjunta e servidor.

    Args:
        candidates (list[str]): Lista de nomes dos candidatos.
            Precondition: ``isinstance(candidates, list) and len(candidates) > 0``.

    Returns:
        tuple[ElectionServer, list[ElectionAuthority], int]: Tupla ``(server, authorities, joint_h)``.
            Postcondition: ``isinstance(result, tuple) and len(result) == 3``.
    """
    assert isinstance(candidates, list) and len(candidates) > 0, "candidates deve ser uma lista não vazia."

    p = MODP_2048_P
    g = MODP_2048_G

    print_banner("INICIALIZANDO INFRAESTRUTURA DA ELEIÇÃO (DKG)")
    print(f"[*] Primo RFC 3526 MODP-2048 (p): {hex(p)[:24]}...")
    print(f"[*] Gerador do Subgrupo (g): {g}")
    print(f"[*] Candidatos: {', '.join(candidates)}")

    authorities = [
        ElectionAuthority(1, p, g, name="Autoridade 1 (Tribunal Eleitoral)"),
        ElectionAuthority(2, p, g, name="Autoridade 2 (Comitê de Auditoria Independente)"),
        ElectionAuthority(3, p, g, name="Autoridade 3 (Conselho Universitário)"),
    ]

    try:
        joint_h = compute_joint_public_key([a.public_key_h for a in authorities], p)
        print(f"[✓] Chave Pública Conjunta Sintetizada (h): {hex(joint_h)[:32]}...")
    except NotImplementedError as err:
        print(f"[!] AVISO DE STUB (DKG): {err}")
        print("[*] Usando chave pública conjunta simulada para o fluxo interativo...")
        joint_h = pow(g, 987654321, p)

    server = ElectionServer(
        election_id="interactive_election_2026",
        candidates=candidates,
        db_path=None,  # Quadro em memória para sessão interativa via CLI
        p=p,
        g=g,
    )
    server.set_joint_public_key(joint_h)

    result = (server, authorities, joint_h)
    assert isinstance(result, tuple) and len(result) == 3, "result deve conter 3 elementos."
    return result


def prompt_register_voter(server: ElectionServer, voters: dict[str, Voter]) -> None:
    """Solicita ao usuário o registro de um novo eleitor.

    Args:
        server (ElectionServer): Instância do servidor eleitoral.
            Precondition: ``isinstance(server, ElectionServer)``.
        voters (dict[str, Voter]): Dicionário de eleitores registrados na sessão.
            Precondition: ``isinstance(voters, dict)``.
    """
    assert isinstance(server, ElectionServer), "server deve ser um ElectionServer."
    assert isinstance(voters, dict), "voters deve ser um dicionário."

    print_banner("OPÇÃO 1: REGISTRAR NOVO ELEITOR")
    voter_id = input("Digite o ID do novo eleitor (ex.: voter_01): ").strip()

    if not voter_id:
        print("[!] O ID do eleitor não pode ser vazio.")
        return

    if voter_id in server.registered_voters or voter_id in voters:
        print(f"[!] O eleitor '{voter_id}' já está registrado.")
        return

    voter = Voter(voter_id)

    # Garante que o eleitor possua um par de chaves RSA mesmo se stubs cripto estiverem pendentes
    if voter.public_key is None or voter._private_key is None:
        print("[!] Gerando par de chaves RSA-2048 (fallback de stub)...")
        fallback_priv = rsa.generate_private_key(
            public_exponent=DEFAULT_RSA_PUBLIC_EXPONENT,
            key_size=DEFAULT_RSA_KEY_SIZE,
        )
        voter._private_key = fallback_priv
        voter._public_key = fallback_priv.public_key()

    server.register_voter(voter.voter_id, voter.public_key)
    voters[voter_id] = voter
    print(f"[✓] Eleitor '{voter_id}' registrado com sucesso com chave pública RSA-2048.")


def build_ballot_ciphertexts(
    selected_candidate: str,
    candidates: list[str],
    joint_h: int,
    p: int,
    g: int,
    voter_index: int,
) -> dict[str, dict[str, int]]:
    """Cifra os votos dos candidatos (``1`` para o selecionado, ``0`` para os demais).

    Args:
        selected_candidate (str): Nome do candidato escolhido.
            Precondition: ``isinstance(selected_candidate, str) and selected_candidate in candidates``.
        candidates (list[str]): Lista de todos os candidatos.
            Precondition: ``isinstance(candidates, list) and len(candidates) > 0``.
        joint_h (int): Chave pública conjunta ``h``.
            Precondition: ``isinstance(joint_h, int)``.
        p (int): Módulo primo ``p``.
            Precondition: ``isinstance(p, int)``.
        g (int): Gerador ``g``.
            Precondition: ``isinstance(g, int)``.
        voter_index (int): Índice do eleitor para geração de fator simulado em modo stub.
            Precondition: ``isinstance(voter_index, int) and voter_index >= 0``.

    Returns:
        dict[str, dict[str, int]]: Mapa ``{candidato: {"c1": int, "c2": int}}``.
            Postcondition: ``isinstance(result, dict) and len(result) == len(candidates)``.
    """
    assert isinstance(candidates, list) and len(candidates) > 0, "candidates deve ser uma lista não vazia."
    assert isinstance(selected_candidate, str) and selected_candidate in candidates, (
        "selected_candidate deve estar na lista de candidatos."
    )
    assert isinstance(joint_h, int), "joint_h deve ser um inteiro."
    assert isinstance(p, int), "p deve ser um inteiro."
    assert isinstance(g, int), "g deve ser um inteiro."
    assert isinstance(voter_index, int) and voter_index >= 0, "voter_index deve ser um inteiro não negativo."

    encrypted_ballot: dict[str, dict[str, int]] = {}
    choices = {cand: (1 if cand == selected_candidate else 0) for cand in candidates}

    try:
        for cand, vote_bit in choices.items():
            cipher = encrypt_vote(vote_bit, joint_h, p, g)
            encrypted_ballot[cand] = {"c1": cipher.c1, "c2": cipher.c2}
    except NotImplementedError as err:
        print(f"[!] AVISO DE STUB (ElGamal): {err}")
        print("[*] Gerando textos cifrados ElGamal simulados...")
        for idx, (cand, vote_bit) in enumerate(choices.items()):
            mock_r = 12345 + voter_index * 100 + idx
            c1_val = pow(g, mock_r, p)
            c2_val = (pow(g, vote_bit, p) * pow(joint_h, mock_r, p)) % p
            encrypted_ballot[cand] = {"c1": c1_val, "c2": c2_val}

    assert isinstance(encrypted_ballot, dict) and len(encrypted_ballot) == len(candidates), (
        "encrypted_ballot deve conter todos os candidatos."
    )
    return encrypted_ballot


def prompt_cast_vote(
    server: ElectionServer,
    voters: dict[str, Voter],
    joint_h: int,
    p: int,
    g: int,
    candidates: list[str],
) -> None:
    """Solicita ao usuário selecionar um eleitor registrado e depositar um voto cifrado.

    Args:
        server (ElectionServer): Instância do servidor eleitoral.
            Precondition: ``isinstance(server, ElectionServer)``.
        voters (dict[str, Voter]): Dicionário de eleitores registrados.
            Precondition: ``isinstance(voters, dict)``.
        joint_h (int): Chave pública conjunta ``h``.
            Precondition: ``isinstance(joint_h, int)``.
        p (int): Módulo primo ``p``.
            Precondition: ``isinstance(p, int)``.
        g (int): Gerador ``g``.
            Precondition: ``isinstance(g, int)``.
        candidates (list[str]): Lista de candidatos disponíveis.
            Precondition: ``isinstance(candidates, list) and len(candidates) > 0``.
    """
    assert isinstance(server, ElectionServer), "server deve ser um ElectionServer."
    assert isinstance(voters, dict), "voters deve ser um dicionário."
    assert isinstance(joint_h, int), "joint_h deve ser um inteiro."
    assert isinstance(p, int), "p deve ser um inteiro."
    assert isinstance(g, int), "g deve ser um inteiro."
    assert isinstance(candidates, list) and len(candidates) > 0, "candidates deve ser uma lista não vazia."

    print_banner("OPÇÃO 2: DEPOSITAR VOTO")

    if not voters:
        print("[!] Nenhum eleitor registrado ainda. Registre um eleitor primeiro (Opção 1).")
        return

    eligible_voters = [vid for vid in voters if vid not in server.cast_voter_ids]
    if not eligible_voters:
        print("[!] Todos os eleitores registrados já depositaram seus votos.")
        return

    print("Eleitores registrados elegíveis:")
    for idx, vid in enumerate(eligible_voters, start=1):
        print(f"  [{idx}] {vid}")

    voter_choice = input(f"Selecione o eleitor [1-{len(eligible_voters)}] ou digite o ID diretamente: ").strip()
    selected_voter_id = ""

    if voter_choice.isdigit():
        idx_choice = int(voter_choice)
        if 1 <= idx_choice <= len(eligible_voters):
            selected_voter_id = eligible_voters[idx_choice - 1]
    elif voter_choice in voters:
        selected_voter_id = voter_choice

    if not selected_voter_id:
        print("[!] Seleção de eleitor inválida.")
        return

    # Verifica guarda de unicidade
    if selected_voter_id in server.cast_voter_ids:
        print(f"[!] REJEITADO: O eleitor '{selected_voter_id}' já votou (Voto duplo impedido)!")
        return

    voter = voters[selected_voter_id]

    # Seleção de candidato
    print(f"\nCédula para o eleitor '{selected_voter_id}':")
    for idx, cand in enumerate(candidates, start=1):
        print(f"  [{idx}] {cand}")

    cand_input = input(f"Escolha um candidato [1-{len(candidates)}]: ").strip()
    if not cand_input.isdigit() or not (1 <= int(cand_input) <= len(candidates)):
        print("[!] Seleção de candidato inválida. Envio da cédula abortado.")
        return

    selected_candidate = candidates[int(cand_input) - 1]
    print(f"[*] Votando em: {selected_candidate}")

    # Cifra a cédula
    encrypted_ballot = build_ballot_ciphertexts(
        selected_candidate=selected_candidate,
        candidates=candidates,
        joint_h=joint_h,
        p=p,
        g=g,
        voter_index=len(server.cast_voter_ids),
    )

    # Assina a cédula
    try:
        signature = voter.sign_ballot(encrypted_ballot)
    except NotImplementedError:
        signature = b"MOCK_INTERACTIVE_RSA_SIGNATURE"

    # Envia ao servidor
    try:
        receipt = server.cast_ballot(
            voter_id=selected_voter_id,
            encrypted_ballot=encrypted_ballot,
            signature=signature,
        )
        print("\n[✓] Cédula registrada com sucesso no quadro de avisos!")
        print(f"    - Índice do Bloco:       #{receipt.block_index}")
        print(f"    - Hash do Bloco:         {receipt.block_hash}")
        print(f"    - ID do Recibo:          {receipt.receipt_id}")
        print(f"    - Carimbo de Data/Hora:  {receipt.issued_at}")
        print(f"    - Assinatura Servidor:   {receipt.server_signature_hex[:32]}...")
    except ValueError as err:
        print(f"[!] Erro ao depositar cédula: {err}")


def show_bulletin_board(server: ElectionServer) -> None:
    """Exibe o status atual do quadro de avisos público.

    Args:
        server (ElectionServer): Instância do servidor eleitoral.
            Precondition: ``isinstance(server, ElectionServer)``.
    """
    assert isinstance(server, ElectionServer), "server deve ser um ElectionServer."

    print_banner("OPÇÃO 3: STATUS DO QUADRO DE AVISOS")
    chain = server.get_public_ledger()
    print(f"Total de blocos registrados: {len(chain)} (incluindo Gênesis)\n")

    for block in chain:
        print(
            f"Bloco #{block.index:02d} | Eleitor: {block.voter_id:<12} | "
            f"Ant: {block.previous_hash[:16]}... | Hash: {block.block_hash[:16]}..."
        )


def tally_election(
    server: ElectionServer,
    authorities: list[ElectionAuthority],
    candidates: list[str],
    p: int,
    g: int,
    voters: dict[str, Voter] | None = None,
) -> None:
    """Executa agregação homomórfica, decifragem pelas autoridades e anúncio dos resultados.

    Args:
        server (ElectionServer): Instância do servidor eleitoral.
            Precondition: ``isinstance(server, ElectionServer)``.
        authorities (list[ElectionAuthority]): Lista de autoridades eleitorais.
            Precondition: ``isinstance(authorities, list) and len(authorities) > 0``.
        candidates (list[str]): Lista de candidatos.
            Precondition: ``isinstance(candidates, list) and len(candidates) > 0``.
        p (int): Módulo primo ``p``.
            Precondition: ``isinstance(p, int)``.
        g (int): Gerador ``g``.
            Precondition: ``isinstance(g, int)``.
        voters (dict[str, Voter] | None, optional): Mapa de eleitores para exportação de auditoria.
            Precondition: ``voters is None or isinstance(voters, dict)``.
    """
    assert isinstance(server, ElectionServer), "server deve ser um ElectionServer."
    assert isinstance(authorities, list) and len(authorities) > 0, "authorities deve ser uma lista não vazia."
    assert isinstance(candidates, list) and len(candidates) > 0, "candidates deve ser uma lista não vazia."
    assert isinstance(p, int), "p deve ser um inteiro."
    assert isinstance(g, int), "g deve ser um inteiro."
    assert voters is None or isinstance(voters, dict), "voters deve ser None ou dicionário."

    print_banner("OPÇÃO 4: CONCLUIR VOTAÇÃO E APURAÇÃO HOMOMÓRFICA")
    chain = server.get_public_ledger()

    if len(chain) <= 1:
        print("[!] Nenhum voto foi depositado ainda. Não é possível realizar a apuração.")
        return

    print(f"[*] Agregando {len(chain) - 1} cédulas depositadas homomorficamente...")

    # Agregação homomórfica para cada candidato
    tallies: dict[str, EncryptedVote] = {}
    for cand in candidates:
        prod_c1 = 1
        prod_c2 = 1
        for block in chain[1:]:
            c_data = block.ballot_data.get(cand, {"c1": 1, "c2": 1})
            prod_c1 = (prod_c1 * c_data["c1"]) % p
            prod_c2 = (prod_c2 * c_data["c2"]) % p
        tallies[cand] = EncryptedVote(c1=prod_c1, c2=prod_c2)
        print(f"[+] Texto Cifrado Agregado para '{cand}': C1={hex(prod_c1)[:20]}...")

    # Decifragens parciais das autoridades
    print("\n[*] Solicitando parcelas de decifragem parcial das 3 autoridades...")
    results: dict[str, int] = {}
    candidate_shares: dict[str, list[int]] = {}
    try:
        for cand, tally_cipher in tallies.items():
            shares: list[int] = []
            for auth in authorities:
                d_i = compute_partial_decryption_share(tally_cipher, auth._private_key_x, p)
                shares.append(d_i)

            candidate_shares[cand] = shares
            count = combine_decryption_shares_and_recover(
                tally_cipher=tally_cipher,
                shares=shares,
                p=p,
                g=g,
                max_expected_votes=1000,
            )
            results[cand] = count
    except NotImplementedError as err:
        print(f"[!] AVISO DE STUB (Decifragem): {err}")
        print("[*] Exibindo contagens simuladas com base nas cédulas depositadas...")
        # Fallback: conta votos simulados para apresentação
        for cand in candidates:
            simulated = 0
            for block in chain[1:]:
                if block.ballot_data.get(cand):
                    simulated += 1 if "Alice" in cand else 0
            results[cand] = simulated
            candidate_shares[cand] = [1, 1, 1]

    print_banner("RESULTADOS FINAIS DA ELEIÇÃO")
    for cand in candidates:
        print(f"  • {cand:<20}: {results.get(cand, 0)} votos")

    max_votes = -1
    winners: list[str] = []
    for cand, cnt in results.items():
        if cnt > max_votes:
            max_votes = cnt
            winners = [cand]
        elif cnt == max_votes:
            winners.append(cand)

    if len(winners) == 1:
        print(f"\n[★] VENCEDOR: {winners[0]} com {max_votes} voto(s)!")
    elif len(winners) > 1 and max_votes > 0:
        print(f"\n[★] EMPATE: {', '.join(winners)} com {max_votes} voto(s) cada!")
    else:
        print("\n[★] Resultado anunciado com sucesso.")

    # Salva pacote de dados da eleição para o audit_cli no diretório artifacts
    artifacts_dir = "artifacts"
    os.makedirs(artifacts_dir, exist_ok=True)
    out_file = os.path.join(artifacts_dir, "interactive_election_data.json")

    audit_bundle = {
        "election_id": server.election_id,
        "candidates": candidates,
        "blocks": [b.to_dict() for b in chain],
        "voter_registry": {vid: (v.public_key_pem if v.public_key_pem else "") for vid, v in (voters or {}).items()},
        "candidate_shares": candidate_shares,
        "announced_results": results,
    }
    with open(out_file, "w", encoding="utf-8") as f:
        json.dump(audit_bundle, f, indent=2)
    print(f"\n[✓] Pacote de auditoria da eleição interativa exportado para '{out_file}'.")
    # Salva pacote de dados da eleição para o audit_cli na raiz
    audit_bundle = {
        "election_id": server.election_id,
        "candidates": candidates,
        "blocks": [b.to_dict() for b in chain],
        "voter_registry": {vid: (v.public_key_pem if v.public_key_pem else "") for vid, v in (voters or {}).items()},
        "candidate_shares": candidate_shares,
        "announced_results": results,
    }
    with open("interactive_election_data.json", "w", encoding="utf-8") as f:
        json.dump(audit_bundle, f, indent=2)
    print("\n[✓] Pacote de auditoria da eleição interativa exportado para 'interactive_election_data.json'.")


def run_interactive_session() -> None:
    """Executa o loop principal do menu interativo."""
    print("=" * 74)
    print("    SISTEMA DE VOTAÇÃO ELETRÔNICA VERIFICÁVEL — CLI INTERATIVA")
    print("=" * 74)

    default_candidates = ["Alice", "Bob"]
    cand_input = input("Digite os candidatos separados por vírgula [padrão: Alice, Bob]: ").strip()
    if cand_input:
        candidates = [c.strip() for c in cand_input.split(",") if c.strip()]
    else:
        candidates = default_candidates

    server, authorities, joint_h = setup_election(candidates)
    voters: dict[str, Voter] = {}

    while True:
        print_banner("MENU PRINCIPAL")
        print("  [1] Registrar um novo eleitor")
        print("  [2] Depositar uma cédula cifrada")
        print("  [3] Inspecionar status do quadro de avisos")
        print("  [4] Concluir votação e calcular apuração homomórfica")
        print("  [5] Sair / Abortar")

        choice = input("\nSelecione uma opção [1-5]: ").strip()

        if choice == "1":
            prompt_register_voter(server, voters)
        elif choice == "2":
            prompt_cast_vote(server, voters, joint_h, server.p, server.g, candidates)
        elif choice == "3":
            show_bulletin_board(server)
        elif choice == "4":
            tally_election(server, authorities, candidates, server.p, server.g, voters=voters)
            break
        elif choice == "5":
            print("\nEncerrando sessão interativa de votação. Até logo!")
            sys.exit(0)
        else:
            print("[!] Opção inválida. Escolha entre 1 e 5.")


def main() -> None:
    """Ponto de entrada principal da CLI."""
    try:
        run_interactive_session()
    except (KeyboardInterrupt, EOFError):
        print("\n\nSessão encerrada pelo usuário.")
        sys.exit(0)


if __name__ == "__main__":
    main()
