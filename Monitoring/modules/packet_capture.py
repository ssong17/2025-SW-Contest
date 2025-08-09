#Monitoring/modules/packet_capture.py

import subprocess
import threading
import queue
import logging
import platform
from scapy.all import PcapReader, PcapWriter

# 'packet_monitor' 로거 인스턴스를 가져와 사용
packet_logger = logging.getLogger('packet_monitor')

class PacketCapture:
    """tcpdump를 사용하여 네트워크 패킷을 캡처하고 큐에 저장하는 클래스"""
    def __init__(self, log_dir, tcpdump_interface, tcpdump_port, packet_queue):
        self.tcpdump_process = None
        self.log_dir = log_dir
        self.tcpdump_interface = tcpdump_interface
        self.tcpdump_port = tcpdump_port
        self.packet_queue = packet_queue

    def _stop_tcpdump_process(self):
        """실행 중인 tcpdump 프로세스를 안전하게 종료"""
        if self.tcpdump_process and self.tcpdump_process.poll() is None:
            packet_logger.info(f"이전 tcpdump 프로세스(pid: {self.tcpdump_process.pid}) 종료 시도")
            try:
                # 프로세스에 종료 신호(SIGTERM) 보내기
                self.tcpdump_process.terminate()
                # 3초 동안 프로세스가 종료될 때까지 기다림
                self.tcpdump_process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                # 3초 내에 종료되지 않으면 강제 종료(SIGKILL)
                self.tcpdump_process.kill()
                packet_logger.warning("이전 tcpdump가 시간 내에 종료되지 않아 강제 종료됨")
            except Exception as e:
                packet_logger.error(f"이전 tcpdump 프로세스 처리 중 오류 발생: {e}")
            finally:
                self.tcpdump_process = None
                packet_logger.info("tcpdump 프로세스 종료 완료")
        else:
            packet_logger.info("존재하는 tcpdump 프로세스 없음")

    def _packet_capture_thread(self):
        """
        백그라운드에서 tcpdump를 실행하고,
        캡처된 패킷을 scapy의 PcapReader로 읽어 큐에 넣는 스레드 함수
        """
        # 💡 현재 운영 체제가 Windows인지 확인하여 'wsl' 접두사를 추가
        is_windows = platform.system() == 'Windows'
        
        # tcpdump 명령어 구성
        tcpdump_command = []
        if is_windows:
            tcpdump_command.append('wsl')
        
        tcpdump_command.extend(['tcpdump', '-i', self.tcpdump_interface, '-n', '-U', '-w', '-', '-s', '0', '-B', '8192', 'tcp'])
        
        if self.tcpdump_port:
            tcpdump_command.extend(['port', str(self.tcpdump_port)])

        packet_logger.info(f"tcpdump 명령어 실행: {' '.join(tcpdump_command)}")
        try:
            # subprocess.Popen으로 tcpdump 프로세스 실행
            self.tcpdump_process = subprocess.Popen(
                tcpdump_command,
                stdout=subprocess.PIPE,  # 표준 출력(stdout)을 파이프로 연결
                stderr=subprocess.PIPE,  # 표준 에러(stderr)를 파이프로 연결
                bufsize=0  # 버퍼링 없이 출력/입력 처리
            )
            packet_logger.info(f"tcpdump 프로세스 시작. PID: {self.tcpdump_process.pid}")

            def log_stderr(pipe):
                """stderr를 읽어 로깅하는 보조 스레드"""
                try:
                    for line in iter(pipe.readline, b''):
                        packet_logger.error(f"tcpdump stderr: {line.decode(errors='ignore').strip()}")
                except Exception as e:
                    packet_logger.error(f"stderr 로깅 중 오류 발생: {e}")

            # stderr 로깅을 위한 데몬 스레드 시작
            threading.Thread(target=log_stderr, args=(self.tcpdump_process.stderr,), daemon=True).start()

            # tcpdump의 stdout에서 패킷 데이터를 읽기 위한 PcapReader
            packet_reader = PcapReader(self.tcpdump_process.stdout)

            # 패킷을 읽어와서 큐에 넣는 루프 (패킷 생성자)
            for packet in packet_reader:
                # tcpdump 프로세스가 종료되었는지 확인
                if self.tcpdump_process.poll() is not None:
                    packet_logger.info("tcpdump 프로세스 종료 감지. 패킷 캡처 스레드 종료.")
                    break
                try:
                    self.packet_queue.put(packet, timeout=1)  # 큐에 패킷 넣기 (1초 타임아웃)
                except queue.Full:
                    packet_logger.warning("패킷 큐가 가득 차서 일부 패킷이 버려집니다.")
                except Exception as e:
                    packet_logger.error(f"패킷 큐에 넣는 중 오류 발생: {e}")
                    break
        except subprocess.CalledProcessError as e:
            error_output = e.stderr.decode()
            packet_logger.error(f"tcpdump 명령어 실행 실패: {error_output}")
        except Exception as e:
            packet_logger.error(f"패킷 캡처 스레드에서 오류 발생: {e}")
        finally:
            packet_logger.info("패킷 캡처 스레드 종료 완료.")