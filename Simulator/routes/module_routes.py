# Simulator/routes/module_routes.py

from flask import Blueprint, request, jsonify, Response
import uuid
import json
import logging

from Simulator.utils.logging_manager import *
from Simulator.utils.attack_manager import *

from Simulator.modules.reconnaissance import Reconnaissance

module_bp = Blueprint('module_bp', __name__)
logger = logging.getLogger(__name__)

MODULE_MAP = {
    "reconnaissance": Reconnaissance
}

@module_bp.route('/<module>/start', methods=['POST'])
def start_attack_endpoint(module):
    data = request.json # 요청 본문에서 JSON 데이터 파싱

    # 요청 데이터에서 필요한 인자들을 추출
    attack_name = data.get('attack_name')
    attack_type = data.get('attack_type')
    target_url = data.get('target_url')

    logger.info(f"target: {target_url}")
    
    attacker_ip = data.get('attacker_ip') 
    attacker_port = data.get('attacker_port')
    scapy_packet_type = data.get('scapy_packet_type') 
    scapy_count = data.get('scapy_count', 100) 

    if not target_url:
        logger.warning("대상 URL 없이 공격 시작 요청 받음. 요청을 거부합니다.")
        return jsonify({"status": "error", "message": "대상 URL을 입력해주세요."}), 400

    if not target_url:
        logger.warning("공격 유형 이름 없이 공격 시작 요청 받음. 요청을 거부합니다.")
        return jsonify({"status": "error", "message": "공격 유형을 지정해주세요"}), 400
    
    attack_module_instance = None
    attack_function = None
    
    attack_module_class = MODULE_MAP.get(attack_name)

    try:
        attack_module_instance = attack_module_class(target=target_url)
        attack_function = attack_module_instance.run
    
    except Exception as e:
        logger.error(f"{attack_name} 인스턴스 초기화 중 오류 발생: {e}", exc_info=True)
        return jsonify({"status": "error", "message": f"공격 모듈 초기화 중 오류 발생: {e}"}), 500
    
    if not attack_module_instance or not attack_function:
        logger.error("공격 모듈 인스턴스 또는 실행 함수를 초기화하지 못했습니다.")
        return jsonify({"status": "error", "message": "공격 초기화에 실패했습니다."}), 500
    
    attack_id = str(uuid.uuid4()) #공격에 대한 고유 UUID 생성
    
    attack_args = {
        'target': target_url,
        'types': attack_type,
        'attacker_ip': attacker_ip,     # 공격자 IP 주소
        'attacker_port': attacker_port, # 공격자 포트
        'scapy_packet_type': scapy_packet_type, # Scapy 패킷 유형
        'scapy_count': scapy_count,     # Scapy 패킷 개수
    }
    
    log_attack_name = attack_name if attack_name else f"{attack_name} on {target_url}"
    logger.info(f"{target_url} 에 대한 '{attack_name}' 시작 요청 받음. 전달 인자: {attack_args}")
    
    success, message = init_attack(
        function=attack_function, 
        name=log_attack_name, 
        id=attack_id,
        type=attack_type, 
        **attack_args
    )
    
    if success:
        return jsonify({"status": "success", "message": message, "attack_id": attack_id})
    else:
        return jsonify({"status": "error", "message": message}), 500

    
@module_bp.route('/<module>/stop', methods=['POST'])
def stop_attack_endpoint(module): #공격 중지
    logger.info("공격 중지 요청")
    success, message = stop_attack()
    return jsonify({"status": "success" if success else "error", "message": message})

@module_bp.route('/attack_status', methods=['GET'])
def get_attack_status_endpoint(): #공격 상태 정보 반환
    logger.info("공격 상태 요청")
    return jsonify(get_attack_status())

@module_bp.route('/sse')
def stream_logs(): #실시간 로그 스트리밍
    return Response(get_sse_generator(), mimetype="text/event-stream")