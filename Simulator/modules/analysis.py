# Simulator/modules/analysis.py

import threading
import queue
import json
import os
from urllib.parse import urlparse
from typing import Dict, Any, List, Optional

from Simulator.utils.logging_manager import setup_logger
from Simulator.utils.subprocess_runner import SubprocessRunner

logger = setup_logger(name='Analysis', file_logging=True)

class Analysis:
    def __init__(self, target: str):
        self.target = target
        self.parsed_target = urlparse(self.target)
        self.host = self.parsed_target.hostname
        self.port = self.parsed_target.port or (443 if self.parsed_target.scheme == 'https' else 80)
        
        self.stop_event: Optional[threading.Event] = None
        self.log_queue: Optional[queue.Queue] = None
        self.pids: List[int] = []
        self.subprocess_runner: Optional[SubprocessRunner] = None

    def _check_dependency(self, tool_names: List[str]) -> bool:
        """
        필요한 외부 도구 존재 여부 및 종속성 확인
        """
        if not self.subprocess_runner:
            logger.error("SubprocessRunner가 초기화되지 않았습니다. run() 메서드가 먼저 호출되어야 합니다.")
            return False

        all_dependencies_met = True
        
        # 중복 제거
        unique_tools = list(set(tool_names))
        
        # 각 도구의 존재 여부를 확인
        for tool in unique_tools:
            if not self.subprocess_runner.check_tool_existence(tool):
                all_dependencies_met = False
        
        # Wapiti의 경우, jq의 존재 여부도 확인해야 함
        if 'wapiti' in unique_tools and all_dependencies_met:
            if not self.subprocess_runner.check_tool_existence('jq'):
                logger.error("'jq'가 설치되어 있지 않습니다. Wapiti JSON 출력을 처리하기 위해 설치해주세요.", extra={'type': 'Dependency'})
                all_dependencies_met = False
        
        # XSStrike를 사용하는 경우 fuzzywuzzy 라이브러리도 확인합니다.
        if 'xsstrike' in unique_tools:
            if not self.subprocess_runner.check_tool_existence('fuzzywuzzy'):
                logger.error("XSStrike를 실행하려면 'fuzzywuzzy' 라이브러리가 필요합니다. 'pip install fuzzywuzzy'를 통해 설치해 주세요.")
                dependency = False
                
        return all_dependencies_met

    def run(self, stop_event: threading.Event, log_queue: queue.Queue, pids: List[int], **args):
        """
        메인 실행 메서드
        """
        self.stop_event = stop_event
        self.log_queue = log_queue
        self.pids = pids
        self.subprocess_runner = SubprocessRunner(logger, self.stop_event, self.log_queue, self.pids)
        
        types = args.get('types', [])
        
        if not self._check_dependency(types):
            return {"status": "error", "message": "필수 종속성이 충족되지 않았습니다."}
        
        results = {}
        recon_results = args.get('recon_results', {})
        
        # 해당하는 모듈 순차 실행
        if 'nuclei' in types and not self.stop_event.is_set():
            results['nuclei_scan'] = self._nuclei()

        if 'wapiti' in types and not self.stop_event.is_set():
            results['wapiti_scan'] = self._wapiti()
        
        status = "success"
        failed_modules = []
        
        for module_name, res in results.items():
            if 'error' in res:
                status = 'failed'
                failed_modules.append(module_name)
            
        message = "모든 모듈이 성공적으로 완료되었습니다." if status == "success" else f"다음 모듈에서 실패: {', '.join(failed_modules)}"
        
        if self.stop_event.is_set():
            status = 'stopped'
            message = '사용자에 의해 분석이 중단되었습니다.'

        logger.info(message, extra={'type': 'Analysis'})

        return {"status": status, "message": message, "result": results}

    def _nuclei(self) -> Dict[str, Any]:
        """
        Nuclei 스캔 실행 및 결과 처리
        """
        logger.info("Nuclei 실행 시작", extra={'type': 'nuclei'})
        nuclei_cmd = ["nuclei", "-u", self.target, "-silent", "-et", "info"]

        success, stdout, stderr = self.subprocess_runner.execute_command(
            cmd=nuclei_cmd, log_type="nuclei"
        )
        
        if success:
            findings = stdout.splitlines()
            logger.info(f"Nuclei 탐지 결과: {len(findings)}개 항목", extra={'type': 'nuclei'})
            return {"result": findings}
        else:
            return {"error": stderr}

    def _wapiti(self) -> Dict[str, Any]:
        """
        Wapiti 스캔 실행 및 결과 처리. jq를 사용하여 JSON 파싱을 개선
        """
        logger.info("Wapiti 실행 시작", extra={'type': 'wapiti'})
        wapiti_cmd = ["wapiti", "-u", self.target, "-o", "-", "-f", "json"]

        success, stdout, stderr = self.subprocess_runner.execute_command(
            cmd=wapiti_cmd, log_type="wapiti"
        )
        
        if success:
            try:
                json_start = stdout.find('{')
                json_end = stdout.rfind('}')
                
                if json_start != -1 and json_end != -1:
                    json_str = stdout[json_start:json_end+1]
                    wapiti_result = json.loads(json_str)
                    
                    findings = []
                    if 'vulnerabilities' in wapiti_result:
                        for vuln_type, vulns in wapiti_result['vulnerabilities'].items():
                            for vuln in vulns:
                                findings.append(f"{vuln_type} - {vuln['info']}")
                    
                    logger.info(f"Wapiti 탐지 결과: {len(findings)}개 항목", extra={'type': 'wapiti'})
                    return {"result": findings}
                else:
                    logger.error("Wapiti 출력에서 유효한 JSON 데이터를 찾을 수 없습니다.", extra={'type': 'wapiti'})
                    return {"error": "Wapiti output does not contain valid JSON."}

            except json.JSONDecodeError as e:
                logger.error(f"Wapiti JSON 출력 파싱 오류: {e}", extra={'type': 'wapiti'})
                return {"error": f"Wapiti JSON output parsing failed: {e}"}
        else:
            return {"error": stderr}