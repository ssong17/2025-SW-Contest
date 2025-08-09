# Simulator/api/module_endpoints.py

from flask import Blueprint, request, jsonify, Response
import uuid
import logging

import Simulator.utils.attack_manager as am
from Simulator.utils.logging_manager import stream_logs_to_sse  # ← 만약 am.get_sse_generator 쓸 거면 아래에서 교체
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
    """안전한 JSON 파싱 (잘못된 JSON 시 None)."""
    return request.get_json(silent=True) or {}

def _as_int(val, default=None):
    try:
        return int(val)
    except (TypeError, ValueError):
        return default

def _normalize_types(t):
    """문자열/리스트 혼용되는 types를 리스트로 정규화."""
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
    iface = payload.get("eth0")  # 선택사항: 캡처 인터페이스 지정
    scapy_packet_type = payload.get("scapy_packet_type")
    scapy_count = _as_int(payload.get("scapy_count"), 100)
    self_command = payload.get("selfCommand")  # 모듈 내부 파라미터 컨벤션 유지

    # 3) 필수값 검증
    # self 타입이 없는 경우 target_url 필수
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
    #   - 인스턴스 생성 시 target 인자 사용 (모듈의 __init__ 시그니처에 맞춤)
    attack_instance = attack_cls(target=target_url)
    attack_id = str(uuid.uuid4())

    # attack_manager로 넘길 인자(스니퍼/모듈 모두 필요할 수 있는 공통 인자)
    attack_args = {
        "target_url": target_url,
        "attacker_ip": attacker_ip,
        "attacker_port": attacker_port,
        "iface": iface,
        "scapy_packet_type": scapy_packet_type,
        "scapy_count": scapy_count,
        "selfCommand": self_command,
        "attack_name": module_key,
        # 필요하다면 여기서 target_ip/port를 선해결해서 넘겨도 됨(attack_manager에서 다시 보강 resolve)
        # "target_ip": ..., "target_port": ... 
    }

    logger.debug("공격 시작 요청: module=%s, attack_id=%s, args=%s", module_key, attack_id, attack_args)

    # 6) 공격 시작
    ok, msg = am.init_attack(
        function=attack_instance.run,
        name=module_key,    # attack_manager에서 attack_name으로 사용
        id=attack_id,
        types=types,        # 일관 유지
        # password=payload.get("password"),  # 필요시 열어두기
        **attack_args
    )

    if ok:
        # 비동기 시작 → 202 Accepted가 의미상 더 적절
        return jsonify({"status": "success", "message": msg, "attack_id": attack_id}), 202
    else:
        # 이미 409를 위에서 걸렀으므로 여기선 내부 실패로 500
        return jsonify({"status": "error", "message": msg}), 500

@module_bp.route('/<module>/stop', methods=['POST'])
def stop_attack_endpoint(module: str):
    logger.warning("공격 중지 요청")
    success, message = am.stop_current_attack()
    # 실행 중이 아닐 때는 200을 주되 status=error로 명확히 알림
    return jsonify({"status": "success" if success else "error", "message": message}), 200

@module_bp.route('/attack_status', methods=['GET'])
def get_attack_status_endpoint():
    logger.debug("공격 상태 요청")
    return jsonify(am.get_attack_status()), 200

@module_bp.route('/sse')
def stream_logs():
    # logging_manager의 stream_logs_to_sse를 쓰는 경우 유지.
    # attack_manager의 get_sse_generator를 쓰려면 아래 두 줄로 교체:
    #   gen = am.get_sse_generator()
    #   return Response(gen, mimetype="text/event-stream")
    return Response(stream_logs_to_sse(), mimetype="text/event-stream")
