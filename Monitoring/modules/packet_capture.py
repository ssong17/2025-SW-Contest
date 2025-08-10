#Monitoring/modules/packet_capture.py

import subprocess
import threading
import queue
import logging
import platform
from scapy.all import PcapReader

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
                self.tcpdump_process.terminate()
                self.tcpdump_process.wait(timeout=3)
            except subprocess.TimeoutExpired:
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
        is_windows = platform.system() == 'Windows'
        
        tcpdump_command = []
        if is_windows:
            tcpdump_command.append('wsl')
        
        tcpdump_command.extend(['tcpdump', '-i', self.tcpdump_interface, '-n', '-U', '-w', '-', '-s', '0'])
        
        if self.tcpdump_port: #목적지 3000 port만 필터링 (juice-shop port 하드코딩)
            tcpdump_command.extend(['dst', 'port', str(self.tcpdump_port)])

        packet_logger.info(f"tcpdump 명령어 실행: {' '.join(tcpdump_command)}")
        try:
            self.tcpdump_process = subprocess.Popen(
                tcpdump_command,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                bufsize=0
            )
            packet_logger.info(f"tcpdump 프로세스 시작. PID: {self.tcpdump_process.pid}")

            def log_stderr(pipe):
                """stderr를 읽어 로깅하는 보조 스레드"""
                try:
                    for line in iter(pipe.readline, b''):
                        packet_logger.error(f"tcpdump stderr: {line.decode(errors='ignore').strip()}")
                except Exception as e:
                    packet_logger.error(f"stderr 로깅 중 오류 발생: {e}")

            threading.Thread(target=log_stderr, args=(self.tcpdump_process.stderr,), daemon=True).start()

            packet_reader = PcapReader(self.tcpdump_process.stdout)

            for packet in packet_reader:
                if self.tcpdump_process.poll() is not None:
                    packet_logger.info("tcpdump 프로세스 종료 감지. 패킷 캡처 스레드 종료.")
                    break
                try:
                    self.packet_queue.put_nowait(packet)
                except queue.Full:
                    packet_logger.warning("패킷 큐가 가득 차서 패킷을 버립니다. 분석 속도보다 캡처 속도가 빠릅니다.")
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
