"""WIFI-CONFIG-DRIFT (alta, G2.2): el mismo BSSID cambia de seguridad o de canal
entre sesiones del mismo alcance.

Logica: para cada BSSID presente en la sesion actual y en la sesion anterior
(cerrada, del mismo alcance), comparar `security` y `channel`. Un cambio de
WPA2 a open, o de canal, es la señal de que alguien tocó el AP (o de que otro
AP se hizo pasar por él).

Necesita historial: sin sesion anterior cerrada no se puede afirmar nada y la
regla no dispara. Los valores `None` son datos reales ausentes (los logs de
firmware no traen seguridad): un `wpa2` que pasa a `sin dato` tambien cuenta,
porque eso es exactamente lo que un operador quiere ver.
"""

from __future__ import annotations

from ..base import FindingDraft, RuleContext, draft

RULE_ID = "WIFI-CONFIG-DRIFT"
RULE_VERSION = 2


def evaluate(ctx: RuleContext) -> list[FindingDraft]:
    if not ctx.previous_networks:
        return []
    previous = {n.bssid: n for n in ctx.previous_networks}
    findings: list[FindingDraft] = []
    for net in ctx.networks:
        old = previous.get(net.bssid)
        if old is None:
            continue
        cambios: dict[str, object] = {}
        if (old.security or "") != (net.security or ""):
            cambios["seguridad"] = {"antes": old.security, "ahora": net.security}
        if old.channel != net.channel:
            cambios["canal"] = {"antes": old.channel, "ahora": net.channel}
        if not cambios:
            continue
        evidence: dict[str, object] = {
            "bssid": net.bssid,
            "ssid": net.ssid,
            "sesion_anterior": ctx.previous_session_id,
            "cambios": cambios,
        }
        findings.append(
            draft(
                RULE_ID,
                RULE_VERSION,
                "alta",
                f"Deriva de configuracion en {net.ssid or '(sin SSID)'} ({net.bssid})",
                {"bssid": net.bssid, "ssid": net.ssid},
                evidence,
                "Confirmar con el responsable del AP el cambio entre sesiones. "
                "Una seguridad que baja entre sesiones es el indicador mas claro "
                "de un AP alterado o suplantado (posible gemelo malicioso).",
            )
        )
    return findings
