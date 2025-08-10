from flask import Blueprint, request, jsonify, Response
import uuid
import logging

import Simulator.utils.attack_manager as am
from Simulator.utils.logging_manager import stream_logs_to_sse
from Simulator.modules.reconnaissance import Reconnaissance
from Simulator.modules.analysis import Analysis
from Simulator.modules.exploit import Exploit
from Simulator.modules.dos import DoS
from Simulator.modules.generic import Generic
from Simulator.modules.manual import Manual

module_bp = Blueprint('module_bp', __name__)
logger = logging.getLogger(__name__)

MODULE_MAP = {
    "reconnaissance": Reconnaissance,
    "analysis": Analysis,
    "exploit": Exploit,
    "dos": DoS,
    "generic": Generic,
    "manual": Manual
}

def _json():
    return request.get_json(silent=True) or {}

def _as_int(val, default=None):
    try:
        return int(val)
    except (TypeError, ValueError):
        return default

def _normalize_types(t):
    if t is None:
        return []
    if isinstance(t, str):
        # "a,b" 형태도 지원
        parts = [x.strip() for x in t.split(",")]
        return [p for p in parts if p]
    if isinstance(t, (list, tuple, set)):
        return [str(x).strip() for x in t if str(x).strip()]
    return []

@module_bp.route('/<module>/start', methods=['POST'])
def start_attack_endpoint(module: str):
    payload = _json()

    # 1) 모듈 확인: URL 경로 <module>을 단일 소스로 사용 (payload의 attack_name 혼용 금지)
    module_key = (module or "").lower()
    attack_cls = MODULE_MAP.get(module_key)
    if not attack_cls:
        logger.error("알 수 없는 공격 모듈 요청: %s", module_key)
        return jsonify({"status": "error", "message": f"알 수 없는 공격 모듈: {module_key}"}), 404

    # 2) 입력 정규화
    types = _normalize_types(payload.get("types"))
    target_url = payload.get("target_url")
    attacker_ip = payload.get("attacker_ip")
    attacker_port = _as_int(payload.get("attacker_port"))
    iface = payload.get("iface")
    self_command = payload.get("selfCommand")
    
    # 공격 모듈의 특성에 따라 패킷 수정 활성화 여부 결정
    # 예시: 'gobuster'나 'nmap'과 같은 모듈은 패킷 수정이 필요 없음
    # 현재는 'gobuster'가 포함된 'reconnaissance' 모듈에서 임시로 활성화
    enable_packet_modification = False
    if module_key:
        enable_packet_modification = True
        logger.info("정찰 공격 감지. 패킷 수정 기능 활성화.")
    # 다른 모듈에 대해서는 필요에 따라 로직 추가 가능

    # 3) 필수값 검증
    if not target_url and "self" not in [t.lower() for t in types]:
        logger.warning("대상 URL 없이 공격 시작 요청 거부")
        return jsonify({"status": "error", "message": "대상 URL을 입력해주세요."}), 400

    if not types:
        logger.warning("공격 유형(types) 없이 공격 시작 요청 거부")
        return jsonify({"status": "error", "message": "공격 유형(types)을 지정해주세요."}), 400

    # 4) 이미 실행 중인지 사전 확인(충돌 응답 409 권장)
    if am.is_attack_running():
        current = am.get_attack_status()
        msg = f"'{current.get('attack_name')}({current.get('attack_id')})' 실행 중입니다."
        logger.warning(msg)
        return jsonify({"status": "error", "message": msg}), 409

    # 5) 공격 인스턴스 및 파라미터 구성
    attack_instance = attack_cls(target=target_url)
    attack_id = str(uuid.uuid4())

    attack_args = {
        "target_url": target_url,
        "attacker_ip": attacker_ip,
        "attacker_port": attacker_port,
        "iface": iface,
        "selfCommand": self_command,
        "attack_name": module_key,
        "enable_packet_modification": enable_packet_modification,
    }

    logger.debug("공격 시작 요청: module=%s, attack_id=%s, args=%s", module_key, attack_id, attack_args)

    # 6) 공격 시작
    ok, msg = am.init_attack(
        function=attack_instance.run,
        name=module_key,
        id=attack_id,
        types=types,
        **attack_args
    )

    if ok:
        return jsonify({"status": "success", "message": msg, "attack_id": attack_id}), 202
    else:
        return jsonify({"status": "error", "message": msg}), 500

@module_bp.route('/<module>/stop', methods=['POST'])
def stop_attack_endpoint(module: str):
    logger.warning("공격 중지 요청")
    success, message = am.stop_current_attack()
    return jsonify({"status": "success" if success else "error", "message": message}), 200

@module_bp.route('/attack_status', methods=['GET'])
def get_attack_status_endpoint():
    logger.debug("공격 상태 요청")
    return jsonify(am.get_attack_status()), 200

@module_bp.route('/sse')
def stream_logs():
    return Response(stream_logs_to_sse(), mimetype="text/event-stream")
