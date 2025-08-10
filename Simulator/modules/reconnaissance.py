import threading
import queue
import json
import re
import os
import time
from urllib.parse import urlparse
from typing import Dict, Any, List
import xml.etree.ElementTree as ET

from Simulator.utils.logging_manager import setup_logger
from Simulator.utils.subprocess_runner import SubprocessRunner

logger = setup_logger(name='Reconnaissance', file_logging=True)

# Reconnaissance 작업 수행 클래스
class Reconnaissance:
    DEFAULT_MAX_CONCURRENCY = 15

    def __init__(self, target: str):
        self.target = target
        self.parsed_target = urlparse(self.target)
        self.host = self.parsed_target.hostname
        self.port = self.parsed_target.port or (443 if self.parsed_target.scheme == 'https' else 80)
        
        self.wordlist_path = None
        self.nm = None
        
        self.stop_event: threading.Event = None
        self.log_queue: queue.Queue = None
        self.pids: List[int] = []
        self.subprocess_runner: SubprocessRunner = None
        self.wsl_user = ""

    """
    필요한 외부 도구, 파일 존재 여부 확인 (SubprocssRunner 이용)
    tool_name : 전달 된 공격 tool 이름
    """
    def _check_dependency(self, tool_names: List[str]) -> bool:
        dependency = True
        
        if not self.subprocess_runner:
            logger.error("SubprocessRunner가 초기화되지 않았습니다. run() 메서드가 먼저 호출되어야 합니다.")
            return False

        unique_tools = list(set(tool_names))
        
        for tool in unique_tools:
            if not self.subprocess_runner.check_tool_existence(tool):
                dependency = False

        if 'gobuster' in unique_tools and dependency:
            # check_file_path 메서드를 사용하여 wordlist file 존재 여부 및 경로 확인
            seclist_path = self.subprocess_runner.check_file_path("~/SecLists/Discovery/Web-Content/common.txt")
            if seclist_path:
                self.wordlist_path = seclist_path
            else:
                logger.error("Wordlist를 찾을 수 없습니다. SecLists 설치를 확인해주세요.", extra={'type': 'Dependency'})
                dependency = False
        
        return dependency

    # 메인 실행 메서드
    def run(self, stop_event: threading.Event, log_queue: queue.Queue, pids: List[int], **args):
        self.stop_event = stop_event
        self.log_queue = log_queue
        self.pids = pids
        self.subprocess_runner = SubprocessRunner(logger, self.stop_event, self.log_queue, self.pids)
        
        result = {}
        types = args.get('types', [])
        
        # 의존성 검사
        if not self._check_dependency(types):
            return {"status": "error", "message": "필수 종속성이 충족되지 않았습니다."}
        
        # 해당하는 모듈 순차 실행
        if 'gobuster' in types:
            result['gobuster_finding'] = self._gobuster(
                threads=args.get('threads', self.DEFAULT_MAX_CONCURRENCY))

        if 'nikto' in types:
            result['nikto_finding'] = self._nikto()

        if 'nmap' in types:
            result['nmap_scan'] = self._nmap()
        
        # 최종 상태 결정
        status = "success"
        failed_modules = []
        
        for module_name, res in result.items():
            if res and 'error' in res:
                status = 'failed'
                failed_modules.append(module_name)
            
        message = "모듈이 성공적으로 완료되었습니다." if status == "success" else f"다음 모듈에서 실패: {', '.join(failed_modules)}"
        logger.info(message, extra={'type': 'Reconnaissance'})

        return {"status": status, "message": message, "result": result}
    
    def _gobuster(self, threads: int):
        if self.stop_event.is_set():
            return {"status": "stopped", "message": "사용자에 의해 중지되었습니다."}

        if not self.wordlist_path:
            logger.warning("Wordlist를 찾을 수 없어 실행을 건너뜁니다.", extra={'type': 'gobuster'})
            return {"error": "Wordlist not found."}

        target = f"{self.parsed_target.scheme}://{self.host}"
        if self.port and self.port not in [80, 443]:
            target += f":{self.port}"
        
        logger.info(f"Gobuster 실행 시작. wordlist path={self.wordlist_path}, thread={threads}", extra={'type': 'gobuster'})
        
        #1차 명령어 실행
        gobuster_cmd = [
            "gobuster", "dir", "-u", target, "-w", self.wordlist_path, "-t", str(threads), "-q"
        ]
        
        success, stdout, stderr = self.subprocess_runner.execute_command(
            cmd=gobuster_cmd, log_type="gobuster"
        )
        
        if success:
            found_paths = [
                line.split(' ')[0].strip()
                for line in stdout.splitlines()
                if '(Status: 200)' in line or '(Status: 301)' in line or '(Status: 302)' in line
            ]
            logger.info(f"Gobuster로 발견된 유효 경로 {len(found_paths)}개", extra={'type': 'gobuster'})
            return {"result": found_paths}
        
        else:
            # Stderr에서 길이 추출
            match = re.search(r'\(Length: (\d+)\)', stderr)
            if match:
                exclude_length = match.group(1)
                logger.warning(f"Gobuster 에러 감지. 길이 {exclude_length}을(를) 제외하고 재시도합니다.", extra={'type': 'gobuster'})
                
                # 2차 명령어 실행 (길이 제외 옵션 추가)
                gobuster_cmd_retry = gobuster_cmd + ["--exclude-length", exclude_length]
                
                success, stdout, stderr = self.subprocess_runner.execute_command(
                    cmd=gobuster_cmd_retry, log_type="gobuster"
                )
                
                if success:
                    found_paths = [
                        line.split(' ')[0].strip()
                        for line in stdout.splitlines()
                        if '(Status: 200)' in line or '(Status: 301)' in line or '(Status: 302)' in line
                    ]
                    logger.info(f"Gobuster로 발견된 유효 경로 {len(found_paths)}개", extra={'type': 'gobuster'})
                    return {"result": found_paths}
            else:
                return {"error": stderr}
            
    def _nikto(self):
        """
        Nikto를 사용하여 웹 서버 취약점 스캔을 수행합니다.
        """
        if self.stop_event.is_set():
            return {"status": "stopped", "message": "사용자에 의해 중지되었습니다."}
        
        base_url = f"{self.parsed_target.scheme}://{self.host}"
        if self.port and self.port not in [80, 443]:
            base_url += f":{self.port}"
            
        logger.info("Nikto 실행 시작", extra={'type': 'nikto'})
        nikto_cmd = [
            "nikto", "-h", base_url, "-o", "-", "-Format", "txt",
        ]

        success, stdout, stderr = self.subprocess_runner.execute_command(
            cmd=nikto_cmd, log_type="nikto"
        )
        
        if success:
            nikto_findings = [
                line.strip()
                for line in stdout.splitlines()
                if line.strip().startswith('+')
            ]
            logger.info(f"Nikto 탐지 결과: {len(nikto_findings)}개 항목", extra={'type': 'nikto'})
            return {"result": nikto_findings}
        else:
            return {"error": stderr}

    def _nmap(self):
        """
        Nmap을 사용하여 포트 스캔과 OS 지문 인식을 수행합니다.
        """
        if self.stop_event.is_set():
            return {"status": "stopped", "message": "사용자에 의해 중지되었습니다."}

        if not self.host:
            logger.error("유효한 호스트 이름이 없습니다.", extra={'type': 'nmap'})
            return {"error": "No valid host for Nmap scanning."}
        
        logger.info("Nmap 실행 시작", extra={'type': 'nmap'})
        nmap_cmd = [
            'sudo', 'nmap', '-sV', '-sC', '-O', '-p-', '--exclude-ports', '5000,5001',
            '-oX', '-', self.host
        ] #5000, 5001 지금 flask로 돌리고 있는 서버라 제외
        
        success, stdout, stderr = self.subprocess_runner.execute_command(
            cmd=nmap_cmd, log_type="nmap"
        )
                  
        if not success:
            logger.error(f"Nmap 스캔 실패: {stderr}", extra={'type': 'Nmap Scan'})
            return {"error": f"Nmap scanning failed: {stderr}"}

        # XML 출력 파싱
        try:
            root = ET.fromstring(stdout)
            host_element = root.find(".//host")

            if host_element is None:
                logger.error("호스트를 찾을 수 없거나 응답이 없습니다.", extra={'type': 'Nmap Scan'})
                return {"error": "Host is not responding or could not be found."}

            # 포트 정보 추출
            port_info = {}
            for port_element in host_element.findall(".//port"):
                state_element = port_element.find("state")
                service_element = port_element.find("service")

                port_id = port_element.get("portid")
                protocol = port_element.get("protocol")

                if state_element is not None and state_element.get("state") == "open":
                    port_key = f"{port_id}/{protocol}"
                    port_info[port_key] = {
                        'state': "open",
                        'name': service_element.get("name", ""),
                        'product': service_element.get("product", ""),
                        'version': service_element.get("version", "")
                    }

            # OS 정보 추출
            os_info = {}
            osmatch_elements = host_element.findall(".//osmatch")
            if osmatch_elements:
                for os_match in osmatch_elements:
                    os_info[os_match.get("name", "")] = os_match.get("accuracy", "")

            logger.info(f"Nmap 스캔 완료. 열린 포트: {len(port_info)}개 / 추정 된 OS: {json.dumps(os_info)}", extra={'type': 'Nmap Scan'})

            return {
                "port_scan_result": port_info,
                "os_fingerprinting_result": os_info if os_info else "No OS detected or insufficient permissions."
            }

        except ET.ParseError as e:
            logger.error(f"Nmap XML 출력 파싱 오류: {e}", extra={'type': 'Nmap Scan'})
            return {"error": f"Failed to parse Nmap output: {e}"}
        except Exception as e:
            logger.error(f"Nmap 스캔 중 예상치 못한 오류: {e}", extra={'type': 'Nmap Scan'})
            return {"error": f"An unexpected error occurred during Nmap scan: {str(e)}"}