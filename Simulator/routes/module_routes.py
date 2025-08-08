# Simulator/routes/module_routes.py
from flask import Blueprint, request, jsonify, Response
import uuid
import logging

from Simulator.utils.logging_manager import setup_logger, stream_logs_to_sse
import Simulator.utils.attack_manager as am
from Simulator.modules.reconnaissance import Reconnaissance


module_bp = Blueprint('module_bp', __name__)
logger = logging.getLogger(__name__)

MODULE_MAP = {
    "reconnaissance": Reconnaissance,
}

@module_bp.route('/<module>/start', methods=['POST'])
def start_attack_endpoint(module):
    data = request.json
    attack_name = data.get('attack_name')
    attack_type = data.get('types')
    target_url = data.get('target_url')
    self_command = data.get('selfCommand')
    
    # 필수 입력값 검증
    if not target_url and 'self' not in (attack_type or []):
        logger.warning("대상 URL 없이 공격 시작 요청 받음. 요청을 거부합니다.")
        return jsonify({"status": "error", "message": "대상 URL을 입력해주세요."}), 400

    if not attack_type:
        logger.warning("공격 유형 이름 없이 공격 시작 요청 받음. 요청을 거부합니다.")
        return jsonify({"status": "error", "message": "공격 유형을 지정해주세요"}), 400

    # 모듈 클래스 가져오기
    attack_module_class = MODULE_MAP.get(attack_name)
    if not attack_module_class:
        logger.error(f"알 수 없는 공격 모듈: {attack_name}")
        return jsonify({"status": "error", "message": f"알 수 없는 공격 모듈: {attack_name}"}), 404

    attack_id = str(uuid.uuid4())
    
    # 공격 인자 설정
    attack_args = {
        'target_url': target_url,
        'types': attack_type,
        'attacker_ip': data.get('attacker_ip'),
        'attacker_port': data.get('attacker_port'),
        'scapy_packet_type': data.get('scapy_packet_type'),
        'scapy_count': data.get('scapy_count', 100),
        'selfCommand': self_command,
        'attack_name': attack_name
    }

    logger.debug(f"{target_url}에 대한 '{attack_name}' 시작 요청 받음. 전달 인자: {attack_args}")
    attack_instance = attack_module_class(target=target_url)
    
    # 공격 시작
    success, message = am.init_attack(
        function=attack_instance.run,  # 인스턴스의 run 메서드를 호출합니다.
        name=attack_name,
        id=attack_id,
        **attack_args
    )
    
    if success:
        return jsonify({"status": "success", "message": message, "attack_id": attack_id})
    else:
        # init_attack 실패 시, 추가적인 정리 필요 없음 (init_attack 내부에서 처리)
        return jsonify({"status": "error", "message": message}), 500

@module_bp.route('/<module>/stop', methods=['POST'])
def stop_attack_endpoint(module):
    logger.info("공격 중지 요청")
    # 패킷 매니저 중지 로직은 stop_attack 내부에 포함되어 있으므로 중복 호출 제거
    success, message = am.stop_attack()
    return jsonify({"status": "success" if success else "error", "message": message})

@module_bp.route('/attack_status', methods=['GET'])
def get_attack_status_endpoint():
    logger.debug("공격 상태 요청")
    return jsonify(am.get_attack_status())

@module_bp.route('/sse')
def stream_logs():
    return Response(stream_logs_to_sse(), mimetype="text/event-stream")