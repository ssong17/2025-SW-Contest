document.addEventListener('DOMContentLoaded', () => {
    const packetLogDiv = document.getElementById('packet-log');
    const startButton = document.getElementById('startMonitoringButton');
    const stopButton = document.getElementById('stopMonitoringButton');
    const clearButton = document.getElementById('clearLogButton');
    let eventSource = null;

    const escapeHtml = (text) => text.replace(/[&<>"']/g, (m) => ({
        '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#039;'
    })[m]);

    const appendLog = (message, type = 'normal') => {
        const div = document.createElement('div');
        div.classList.add('packet-entry');
        if (type === 'error') div.classList.add('error-message');
        if (type === 'status') div.classList.add('status-message');
        div.innerHTML = message;
        packetLogDiv.prepend(div);

        if (packetLogDiv.children.length > 500) {
            packetLogDiv.removeChild(packetLogDiv.lastChild);
        }
    };

    const startMonitoring = () => {
        if (eventSource) {
            eventSource.close();
            eventSource = null;
        }

        appendLog("패킷 스트림 연결 중...", 'status');
        eventSource = new EventSource('/stream_packets');

        eventSource.onopen = () => {
            console.log("SSE connection opened.");
            startButton.disabled = true;
            stopButton.disabled = false;
            packetLogDiv.innerHTML = '<p class="status-message">실시간 패킷 모니터링이 시작되었습니다.</p>';
        };

        eventSource.onmessage = (event) => {
            try {
                const data = JSON.parse(event.data);
                if (data.error) {
                    appendLog(`오류: ${data.error}`, 'error');
                    stopMonitoring();
                    return;
                }

                const date = new Date(data.timestamp * 1000);
                const timeString = date.toLocaleTimeString() + '.' + date.getMilliseconds().toString().padStart(3, '0');

                let html = `
                    <span class="packet-meta"><strong>[${timeString}]</strong></span>
                    <strong>${data.src_ip}:${data.src_port}</strong> &rarr; 
                    <strong>${data.dst_ip}:${data.dst_port}</strong> | 
                    Protocol: ${data.protocol} | Length: ${data.length} bytes<br>
                    <span class="packet-meta">Summary: ${data.summary}</span>
                `;

                if (data.payload_preview) {
                    html += `<br><span class="packet-payload">Payload Preview: <em>${escapeHtml(data.payload_preview)}</em></span>`;
                }

                appendLog(html);

            } catch (e) {
                console.error("Error parsing message:", e, event.data);
                appendLog(`데이터 파싱 오류: ${escapeHtml(event.data)}`, 'error');
            }
        };

        eventSource.onerror = (err) => {
            console.error("EventSource error:", err);
            appendLog(
                eventSource.readyState === EventSource.CLOSED
                    ? "패킷 스트림 연결이 종료되었습니다."
                    : "패킷 스트림 연결 오류 발생. 콘솔을 확인하세요.",
                eventSource.readyState === EventSource.CLOSED ? 'status' : 'error'
            );
            stopMonitoring();
        };
    };

    const stopMonitoring = () => {
        eventSource?.close();
        eventSource = null;
        startButton.disabled = false;
        stopButton.disabled = true;
        appendLog("패킷 모니터링이 중지되었습니다.", 'status');
    };

    const clearLog = () => {
        packetLogDiv.innerHTML = '<p class="status-message">로그가 지워졌습니다.</p>';
    };

    startButton.addEventListener('click', startMonitoring);
    stopButton.addEventListener('click', stopMonitoring);
    clearButton.addEventListener('click', clearLog);
});
