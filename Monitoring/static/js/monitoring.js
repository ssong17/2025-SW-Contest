// Monitoring/static/js/monitoring.js
document.addEventListener('DOMContentLoaded', () => {
    const packetLogDiv = document.getElementById('packet-log');
    const startButton = document.getElementById('startMonitoringButton');
    const stopButton = document.getElementById('stopMonitoringButton');
    const clearButton = document.getElementById('clearLogButton');
    const downloadPcapButton = document.getElementById('downloadPcapButton');

    let eventSource = null;

    /** HTML Escape (XSS 방지) */
    const escapeHtml = (text) => {
        if (text === null || text === undefined) { // null/undefined 값 처리
            return "N/A";
        }
        const map = {
            '&': '&amp;',
            '<': '&lt;',
            '>': '&gt;',
            '"': '&quot;',
            "'": '&#039;'
        };
        return String(text).replace(/[&<>"']/g, m => map[m]);
    };

    /** 로그 출력 */
    function appendLog(message, type = 'normal') {
        const div = document.createElement('div');
        div.classList.add('packet-entry');

        if (type === 'error') div.classList.add('error-message');
        if (type === 'status') div.classList.add('status-message');

        div.innerHTML = message;

        // 로그를 맨 아래에 추가 (성능 향상)
        packetLogDiv.appendChild(div);

        // 최대 로그 개수 유지 (500개 초과 시 가장 오래된 로그 제거)
        if (packetLogDiv.children.length > 500) {
            packetLogDiv.removeChild(packetLogDiv.firstChild); 
        }

        // 스크롤을 항상 맨 아래로 이동하여 최신 패킷이 보이도록 함
        packetLogDiv.scrollTop = packetLogDiv.scrollHeight;
    }

    /** 모니터링 시작 */
    function startMonitoring() {
        if (eventSource && eventSource.readyState !== EventSource.CLOSED) {
            console.log("모니터링이 이미 실행 중입니다.");
            return;
        }

        appendLog("패킷 스트림 연결 중...", 'status');

        eventSource = new EventSource('/stream_packets');

        eventSource.onopen = () => {
            console.log("SSE 연결이 열렸습니다.");
            startButton.disabled = true;
            stopButton.disabled = false;
            downloadPcapButton.disabled = false;

            // 기존 로그를 지우고 시작 메시지 표시
            packetLogDiv.innerHTML = `<p class="status-message">실시간 패킷 모니터링이 시작되었습니다.</p>`;
            packetLogDiv.scrollTop = packetLogDiv.scrollHeight; // 시작 시 스크롤 맨 아래로
        };

        eventSource.onmessage = (event) => {
            try {
                const data = JSON.parse(event.data);

                if (data.error) {
                    appendLog(`오류: ${escapeHtml(data.error)}`, 'error');
                    stopMonitoring(); // 오류 발생 시 클라이언트 측에서도 중지
                    return;
                }

                const date = new Date(data.timestamp * 1000);
                const timeString =
                    date.toLocaleTimeString() +
                    '.' +
                    date.getMilliseconds().toString().padStart(3, '0');

                // 로그 타입은 'normal'로 고정 (오류 검출 메시지 제거)
                let logType = 'normal'; 

                // TCP 플래그 조건부 표시
                const tcpFlagsHtml = data.flags ? ` | 플래그: ${escapeHtml(data.flags)}` : '';

                // Packet HTML 구조 변경: 오류 검출 제거, 페이로드 그대로, 프로토콜은 백엔드에서 넘어온 형식 그대로
                let packetHtml = `
                    <span class="packet-meta"><strong>[${timeString}]</strong></span>
                    <strong>[${escapeHtml(data.number)}]</strong> 
                    <strong>${escapeHtml(data.src_ip)}:${escapeHtml(data.src_port)}</strong> &rarr;
                    <strong>${escapeHtml(data.dst_ip)}:${escapeHtml(data.dst_port)}</strong> |
                    프로토콜: ${escapeHtml(data.protocol)} | 길이: ${escapeHtml(data.length)} bytes
                    ${tcpFlagsHtml}<br>
                    페이로드: <em>${escapeHtml(data.payload_preview)}</em>
                `;
                
                appendLog(packetHtml, logType);

            } catch (e) {
                console.error("메시지 파싱 또는 데이터 처리 중 오류:", e, event.data);
                appendLog(`데이터 파싱 오류: ${escapeHtml(event.data)}`, 'error');
            }
        };

        eventSource.onerror = (err) => {
            console.error("EventSource 실패:", err);

            if (eventSource.readyState === EventSource.CLOSED) {
                appendLog("패킷 스트림 연결이 종료되었습니다.", 'status');
            } else {
                appendLog("패킷 스트림 연결 오류 발생. 콘솔을 확인하세요.", 'error');
            }

            stopMonitoring(); // 오류 발생 시 클라이언트 측에서도 중지
        };
    }

    /** 모니터링 중지 */
    async function stopMonitoring() {
        if (eventSource) {
            eventSource.close();
            eventSource = null;
        }

        // 서버에 tcpdump 프로세스 종료 요청
        try {
            const response = await fetch('/stop_monitoring', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json'
                }
            });
            const result = await response.json();
            console.log("백엔드 중지 응답:", result);
            if (result.status === "success") {
                appendLog("서버의 패킷 캡처 프로세스를 중지했습니다.", 'status');
            } else {
                appendLog(`서버 중지 요청 실패: ${escapeHtml(result.message || '알 수 없는 오류')}`, 'error');
            }
        } catch (e) {
            console.error("백엔드 중지 요청 중 오류 발생:", e);
            appendLog(`서버 중지 요청 중 오류 발생: ${escapeHtml(e.message)}`, 'error');
        }

        startButton.disabled = false;
        stopButton.disabled = true;
        downloadPcapButton.disabled = true;

        appendLog("패킷 모니터링이 중지되었습니다.", 'status');
    }

    /** 로그 초기화 */
    function clearLog() {
        packetLogDiv.innerHTML = `<p class="status-message">로그가 지워졌습니다.</p>`;
        packetLogDiv.scrollTop = packetLogDiv.scrollHeight; // 초기화 후 스크롤 맨 아래로
    }

    // === 이벤트 바인딩 ===
    startButton.addEventListener('click', startMonitoring);
    stopButton.addEventListener('click', stopMonitoring);
    clearButton.addEventListener('click', clearLog);
    downloadPcapButton.addEventListener('click', () => {
        window.location.href = '/download_pcap';
    });
});
