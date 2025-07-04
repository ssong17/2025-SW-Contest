document.addEventListener('DOMContentLoaded', () => {
    const packetLogDiv = document.getElementById('packet-log');
    const startButton = document.getElementById('startMonitoringButton');
    const stopButton = document.getElementById('stopMonitoringButton');
    const clearButton = document.getElementById('clearLogButton');
    const downloadPcapButton = document.getElementById('downloadPcapButton');

    const packetDetailsModal = document.getElementById('packetDetailsModal');
    const modalPacketDetails = document.getElementById('modalPacketDetails');
    const closeButton = document.querySelector('.close-button');

    let eventSource = null;

    /** HTML Escape (XSS 방지) */
    const escapeHtml = (text) => {
        const map = {
            '&': '&amp;',
            '<': '&lt;',
            '>': '&gt;',
            '"': '&quot;',
            "'": '&#039;'
        };
        return text.replace(/[&<>"']/g, m => map[m]);
    };

    /** 로그 출력 */
    function appendLog(message, type = 'normal', fullDetails = null) {
        const div = document.createElement('div');
        div.classList.add('packet-entry');

        if (type === 'error') div.classList.add('error-message');
        if (type === 'status') div.classList.add('status-message');

        div.innerHTML = message;

        if (fullDetails) {
            div.dataset.fullDetails = fullDetails;
        }

        packetLogDiv.prepend(div);

        if (packetLogDiv.children.length > 500) {
            packetLogDiv.removeChild(packetLogDiv.lastChild);
        }
    }

    /** 모니터링 시작 */
    function startMonitoring() {
        if (eventSource && eventSource.readyState !== EventSource.CLOSED) {
            console.log("Monitoring is already running.");
            return;
        }

        appendLog("패킷 스트림 연결 중...", 'status');

        eventSource = new EventSource('/stream_packets');

        eventSource.onopen = () => {
            console.log("SSE connection opened.");
            startButton.disabled = true;
            stopButton.disabled = false;
            downloadPcapButton.disabled = false;

            packetLogDiv.innerHTML = `<p class="status-message">실시간 패킷 모니터링이 시작되었습니다.</p>`;
        };

        eventSource.onmessage = (event) => {
            try {
                const data = JSON.parse(event.data);

                if (data.error) {
                    appendLog(`오류: ${escapeHtml(data.error)}`, 'error'); // escapeHtml 추가
                    stopMonitoring();
                    return;
                }

                const date = new Date(data.timestamp * 1000);
                const timeString =
                    date.toLocaleTimeString() +
                    '.' +
                    date.getMilliseconds().toString().padStart(3, '0');

                let packetHtml = `
                    <span class="packet-meta"><strong>[${timeString}]</strong></span>
                    <strong>${escapeHtml(String(data.src_ip))}:${escapeHtml(String(data.src_port))}</strong> &rarr;
                    <strong>${escapeHtml(String(data.dst_ip))}:${escapeHtml(String(data.dst_port))}</strong> |
                    Protocol: ${escapeHtml(String(data.protocol))} | Length: ${escapeHtml(String(data.length))} bytes<br>
                    <span class="packet-meta">Summary: ${escapeHtml(data.summary)}</span>
                `;

                if (data.payload_preview && data.payload_preview !== "N/A") {
                    packetHtml += `
                        <br>
                        <span class="packet-payload">
                            Payload Preview: <em>${escapeHtml(data.payload_preview)}</em>
                        </span>
                    `;
                }
                appendLog(packetHtml, 'normal', data.full_details); // full_details는 그대로 전달

            } catch (e) {
                console.error("Error parsing message or processing data:", e, event.data);
                appendLog(`데이터 파싱 오류: ${escapeHtml(event.data)}`, 'error');
            }
        };

        eventSource.onerror = (err) => {
            console.error("EventSource failed:", err);

            if (eventSource.readyState === EventSource.CLOSED) {
                appendLog("패킷 스트림 연결이 종료되었습니다.", 'status');
            } else {
                appendLog("패킷 스트림 연결 오류 발생. 콘솔을 확인하세요.", 'error');
            }

            stopMonitoring();
        };
    }

    /** 모니터링 중지 */
    function stopMonitoring() {
        if (eventSource) {
            eventSource.close();
            eventSource = null;
        }

        startButton.disabled = false;
        stopButton.disabled = true;
        downloadPcapButton.disabled = true;

        appendLog("패킷 모니터링이 중지되었습니다.", 'status');
    }

    /** 로그 초기화 */
    function clearLog() {
        packetLogDiv.innerHTML = `<p class="status-message">로그가 지워졌습니다.</p>`;
    }

    // === 이벤트 바인딩 ===
    startButton.addEventListener('click', startMonitoring);
    stopButton.addEventListener('click', stopMonitoring);
    clearButton.addEventListener('click', clearLog);
    downloadPcapButton.addEventListener('click', () => { // 추가
        window.location.href = '/download_latest_pcap';
    });

    downloadPcapButton.addEventListener('click', () => {
        window.location.href = '/download_latest_pcap';
    });

    // === 모달 처리 ===
    packetLogDiv.addEventListener('click', (event) => {
        let target = event.target;

        while (target && !target.classList.contains('packet-entry')) {
            target = target.parentNode;
        }

        if (target && target.dataset.fullDetails) {
            // 여기에 escapeHtml 적용
            modalPacketDetails.textContent = escapeHtml(target.dataset.fullDetails); // 수정
            packetDetailsModal.style.display = 'block';
        }
    });

    closeButton.onclick = () => {
        packetDetailsModal.style.display = 'none';
    };

    window.onclick = (event) => {
        if (event.target === packetDetailsModal) {
            packetDetailsModal.style.display = 'none';
        }
    };
});
