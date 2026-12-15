import csv
import json
from datetime import datetime
from pathlib import Path

MATRIZ_SOD_CONFLITANTE = [
    ({"SOLICITANTE_PAGAMENTO", "APROVADOR_PAGAMENTO"}, "Conflito SoD: Solicitar e Aprovar Pagamentos"),
]

LIMITE_DIAS_INATIVIDADE = 90


def auditar_acessos(caminho_csv: str) -> dict:
    achados = []
    total_analisados = 0

    with open(caminho_csv, mode="r", encoding="utf-8") as arquivo:
        leitor = csv.DictReader(arquivo)
        for linha in leitor:
            total_analisados += 1
            usuario = linha["username"]
            status_ad = linha["status_ad"].strip().upper()
            status_rh = linha["status_rh"].strip().upper()
            dias_sem_logon = int(linha["dias_sem_logon"])
            grupo_priv = linha["grupo_privilegiado"].strip().upper()
            mfa = linha["mfa_ativo"].strip().upper()
            perfis = set(p.strip().upper() for p in linha["perfis_erp"].split(";") if p.strip())

            # Controle 1: Revogacao de desligados (ITGC / ISO 27001 A.5.18)
            if status_ad == "ACTIVE" and status_rh == "TERMINATED":
                achados.append({
                    "usuario": usuario,
                    "severidade": "CRITICO",
                    "controle": "ITGC-IAM-01 (Revogacao de Desligados)",
                    "descricao": "Conta ativa no Active Directory para colaborador desligado no RH."
                })

            # Controle 2: Contas dormentes sem bloqueio (> 90 dias)
            if status_ad == "ACTIVE" and dias_sem_logon > LIMITE_DIAS_INATIVIDADE:
                achados.append({
                    "usuario": usuario,
                    "severidade": "MEDIO",
                    "controle": "ITGC-IAM-02 (Revisao de Inatividade)",
                    "descricao": f"Conta ativa sem autenticacao ha {dias_sem_logon} dias (limite: {LIMITE_DIAS_INATIVIDADE})."
                })

            # Controle 3: Acesso privilegiado sem MFA (ISO 27001 A.8.2 / A.8.5)
            if grupo_priv != "NONE" and mfa != "YES":
                achados.append({
                    "usuario": usuario,
                    "severidade": "CRITICO",
                    "controle": "ITGC-IAM-03 (Privilegio e MFA)",
                    "descricao": f"Conta no grupo privilegiado {grupo_priv} sem autenticacao multifator (MFA)."
                })

            # Controle 4: Segregacao de Funcoes (SoD)
            for combinacao, motivo in MATRIZ_SOD_CONFLITANTE:
                if combinacao.issubset(perfis):
                    achados.append({
                        "usuario": usuario,
                        "severidade": "ALTO",
                        "controle": "ITGC-IAM-04 (Segregacao de Funcoes - SoD)",
                        "descricao": motivo
                    })

    relatorio = {
        "data_execucao": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "total_usuarios_auditados": total_analisados,
        "total_nao_conformidades": len(achados),
        "achados": achados,
    }
    return relatorio


if __name__ == "__main__":
    resultado = auditar_acessos("usuarios_ad_amostra.csv")
    Path("relatorio_auditoria_itgc.json").write_text(
        json.dumps(resultado, indent=2, ensure_ascii=False),
        encoding="utf-8"
    )
    print(f"Usuarios auditados: {resultado['total_usuarios_auditados']}")
    print(f"Nao conformidades encontradas: {resultado['total_nao_conformidades']}\n")
    for item in resultado["achados"]:
        print(f"[{item['severidade']}] {item['usuario']} | {item['controle']} -> {item['descricao']}")  
