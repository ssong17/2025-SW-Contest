// monitoring.js

// 1. Configuration Constants: Store all configurable values in one place.
//    네이밍 컨벤션: UPPER_SNAKE_CASE (상수)
const MONITORING_CONFIG = {
    MAX_LOG_ENTRIES: 500, // 화면에 표시될 최대 로그 개수 (500개 초과 시 오래된 로그부터 삭제)
    API_ENDPOINTS: {
        STREAM_PACKETS: '/stream_packets', // 실시간 패킷 데이터를 받아올 서버 주소
        STOP_MONITORING: '/stop_monitoring', // 서버의 패킷 캡처를 중지시킬 주소
        DOWNLOAD_PCAP: '/download_pcap' // 캡처된 PCAP 파일을 다운로드할 주소
    }
};

// 2. DOM Element References: Store references to all necessary HTML elements.
//    네이밍 컨벤션: camelCase (HTML ID와 일치)
const DOM_ELEMENTS = {
    // Buttons
    startButton: document.getElementById('startButton'),
    stopButton: document.getElementById('stopButton'),
    clearButton: document.getElementById('clearButton'),
    downloadButton: document.getElementById('downloadButton'),

    // Status Indicators
    packetStatusSpan: document.getElementById('statusMessage'),
    monitoringStatusText: document.getElementById('packetStatusText'),

    // Packet Log Table
    packetLogHeader: document.getElementById('packetLogHeader'),
    packetLogTableBody: document.getElementById('packetLogBody'),
    logContainer: document.querySelector('.log-container')
};

let currentEventSource = null;
let currentStatusType = 'normal';

let packetQueue = [];
let isRendering = false;

// --- Utility Functions ---
// 네이밍 컨벤션: camelCase (함수)

/**
 * 3. HTML Escaping Function (`htmlEscape`)
 * 입력된 텍스트의 특수문자를 HTML 엔티티로 변환하여 XSS 공격을 방지합니다.
 * 백엔드에서 보내는 데이터가 이미 안전하다고 보장되지 않는 한, 모든 표시 데이터에 적용하는 것이 좋습니다.
 * @param {string | null | undefined} text - 변환할 문자열.
 * @returns {string} 변환된 문자열
 */
const htmlEscape = (text) => {
    const charMap = {
        '&': '&amp;',
        '<': '&lt;',
        '>': '&gt;',
        '"': '&quot;',
        "'": '&#039;'
    };
    return String(text).replace(/[&<>"']/g, char => charMap[char]);
};

/**
 * 4. 상단 연결 상태(PacketStatus)를 업데이트하고 CSS 클래스를 변경하는 함수
 * @param {string} statusText - 표시할 상태 텍스트 (예: "RUNNING")
 * @param {string} statusType - 상태의 종류 ('green', 'orange', 'red') -> CSS 클래스에 해당
 */
const updateStatus = (statusText, statusType = 'green') => {
    DOM_ELEMENTS.packetStatusSpan.textContent = `${statusText}`;
    DOM_ELEMENTS.packetStatusSpan.className = '';
    DOM_ELEMENTS.packetStatusSpan.classList.add(statusType);
    currentStatusType = statusType;
};

/**
 * 5. 하단 모니터링 상태 메시지를 화면에 업데이트하는 함수
 * @param {string} messageText - 표시할 메시지 텍스트
 */
const updateMonitoringStatusText = (messageText) => {
    DOM_ELEMENTS.monitoringStatusText.textContent = messageText;
};

/**
 * 6. 버튼들의 활성화/비활성화 상태를 업데이트하는 함수
 * @param {boolean} isMonitoringActive - 현재 모니터링이 활성 상태인지 여부 (true/false)
 */
const updateButtonStates = (isMonitoringActive) => {
    DOM_ELEMENTS.startButton.disabled = isMonitoringActive;
    DOM_ELEMENTS.stopButton.disabled = !isMonitoringActive;
    DOM_ELEMENTS.downloadButton.disabled = !isMonitoringActive;
};

/**
 * 7. 수신된 패킷 데이터를 테이블 행의 데이터 배열로 구성하는 함수
 * 모든 필드를 백엔드에서 받아온 데이터 그대로 사용합니다.
 * @param {Object} packetData - 서버로부터 받은 패킷 데이터 객체 (예: {no: 1, time: "09:00:00.123", src_ip: "192.168.1.1", ...})
 * @returns {string[]} - 테이블 한 행에 들어갈 데이터 배열 (각 요소는 이미 HTML 이스케이프 처리됨)
 */
const formatPacketToRowData = (packetData) => {
    return [
        htmlEscape(packetData.no),
        htmlEscape(packetData.time),
        htmlEscape(packetData.src_ip),
        htmlEscape(packetData.dst_ip),
        htmlEscape(packetData.protocol),
        htmlEscape(packetData.length),
        htmlEscape(packetData.info)
    ];
};

/**
 * 8. 새로운 패킷 데이터를 테이블에 추가하는 함수
 * @param {string[]} rowData - 테이블 한 행에 들어갈 데이터 배열
 */
const addPacketRowToTable = (rowData) => {
    const tableRow = document.createElement('tr');
    tableRow.classList.add('packet-entry');

    rowData.forEach(item => {
        const tableData = document.createElement('td');
        tableData.innerHTML = item;
        tableRow.appendChild(tableData);
    });

    DOM_ELEMENTS.packetLogTableBody.appendChild(tableRow);

    if (DOM_ELEMENTS.packetLogTableBody.children.length > MONITORING_CONFIG.MAX_LOG_ENTRIES) {
        DOM_ELEMENTS.packetLogTableBody.removeChild(DOM_ELEMENTS.packetLogTableBody.firstChild);
    }
};

/**
 * 🛠️ 9-1. 버퍼링된 패킷을 렌더링하는 함수 (성능 최적화)
 */
const renderPackets = () => {
    if (packetQueue.length > 0) {
        const packetsToRender = packetQueue.splice(0, Math.min(10, packetQueue.length));
        const fragment = document.createDocumentFragment();

        packetsToRender.forEach(packetData => {
            const rowData = formatPacketToRowData(packetData);
            const tableRow = document.createElement('tr');
            tableRow.classList.add('packet-entry');
            // AI 분석 결과에 따라 행에 클래스를 추가 (이 로직은 서버에서 받아온 AI 결과에 따라 처리되어야 합니다)
            if (packetData.is_suspicious) {
                tableRow.classList.add('suspicious');
            }

            rowData.forEach(item => {
                const tableData = document.createElement('td');
                tableData.innerHTML = item;
                tableRow.appendChild(tableData);
            });
            fragment.appendChild(tableRow);
        });

        DOM_ELEMENTS.packetLogTableBody.appendChild(fragment);

        while (DOM_ELEMENTS.packetLogTableBody.children.length > MONITORING_CONFIG.MAX_LOG_ENTRIES) {
            DOM_ELEMENTS.packetLogTableBody.removeChild(DOM_ELEMENTS.packetLogTableBody.firstChild);
        }

        DOM_ELEMENTS.logContainer.scrollTop = DOM_ELEMENTS.logContainer.scrollHeight;
    }

    if (currentEventSource && currentEventSource.readyState !== EventSource.CLOSED) {
        requestAnimationFrame(renderPackets);
    } else {
        isRendering = false;
    }
};

/**
 * 💡 새로운 함수: uuid를 사용하여 AI 분석 결과를 폴링합니다.
 * @param {string} uuid - AI 분석 요청의 고유 ID
 */
const pollAnalysisResult = (uuid) => {
    // 💡 1초마다 GET 요청을 보냅니다.
    const pollInterval = setInterval(async () => {
        try {
            const response = await fetch(`/analyze_flow/${uuid}`);
            const result = await response.json();

            // 상태 코드에 따른 분기 처리
            if (response.status === 200) {
                // 분석 완료
                clearInterval(pollInterval);
                console.log("AI 분석 최종 결과:", result);

                // AI 분석 결과에 따라 UI 업데이트
                if (result && typeof result === 'object' && result.class_str) {
                    if (result.class_str !== 'NORMAL') {
                        updateStatus('SUSPICIOUS', 'orange');

                        // request 객체 내부의 속성을 가져옵니다.
                        const requestData = result.request || {};
                        const attackMessage = `공격 감지됨 (종류: ${htmlEscape(result.class_str)} / ${htmlEscape(requestData.srcip)}:${htmlEscape(requestData.sport)} → ${htmlEscape(requestData.dstip)}:${htmlEscape(requestData.dsport)})`;
                        updateMonitoringStatusText(attackMessage);

                        // 추가된 로직: 해당 IP/포트 정보를 가진 모든 행에 클래스 추가
                        const attackInfoText = `${requestData.srcip}:${requestData.sport} → ${requestData.dstip}:${requestData.dsport}`;
                        const allRows = DOM_ELEMENTS.packetLogTableBody.querySelectorAll('tr');

                        allRows.forEach(row => {
                            const info_cell_text = row.cells[6].textContent.trim();

                            if (info_cell_text.includes(attackInfoText)) {
                                row.classList.add('suspicious');
                            }
                        });

                    } else {
                        updateStatus('RUNNING', 'green');
                        updateMonitoringStatusText("정상 상태입니다.");
                    }
                } else {
                    updateStatus('ERROR', 'red');
                    updateMonitoringStatusText("AI 분석 결과 형식이 올바르지 않습니다.");
                }

            } else if (response.status === 204) {
                // 분석 진행 중, 계속 대기
                console.log(`AI 분석 진행 중... (UUID: ${uuid})`);
                updateMonitoringStatusText(`AI 분석 진행 중입니다... (UUID: ${uuid})`);
            } else {
                // 비정상 응답 (404 등)
                clearInterval(pollInterval);
                console.error("AI 분석 결과 가져오기 실패:", result.error);
                updateMonitoringStatusText(`AI 분석 오류: ${htmlEscape(result.error)}`);
                updateStatus('ERROR', 'red');
            }
        } catch (e) {
            clearInterval(pollInterval);
            console.error("AI 분석 결과 가져오기 중 오류:", e);
            updateMonitoringStatusText(`AI 분석 오류: 네트워크 오류`);
            updateStatus('ERROR', 'red');
        }
    }, 1000); // 1초마다 요청
};

/**
 * 9-2. 서버와의 SSE (Server-Sent Events) 연결을 설정하고 관리하는 함수
 */
const setupPacketStream = () => {
    if (currentEventSource && currentEventSource.readyState !== EventSource.CLOSED) {
        console.warn("Existing SSE connection is open; closing and restarting.");
        currentEventSource.close();
    }

    currentEventSource = new EventSource(MONITORING_CONFIG.API_ENDPOINTS.STREAM_PACKETS);

    currentEventSource.onopen = () => {
        console.log("SSE connection opened successfully.");
        updateButtonStates(true);
        DOM_ELEMENTS.packetLogTableBody.innerHTML = '';
        updateStatus('RUNNING', 'green');
        updateMonitoringStatusText("실시간 패킷 모니터링이 시작되었습니다.");

        // 🛠️ 렌더링 루프 시작
        if (!isRendering) {
            isRendering = true;
            requestAnimationFrame(renderPackets);
        }
    };

    currentEventSource.onmessage = (event) => {
        try {
            const data = JSON.parse(event.data);

            // 데이터에 'uuid'가 있으면 AI 분석 요청 승인으로 판단합니다.
            if (data.status === "processing" && data.uuid) {
                console.log("AI 분석 요청 승인. 폴링 시작:", data.uuid);
                pollAnalysisResult(data.uuid);
            }
            // 데이터에 'is_suspicious'가 있으면 AI 분석 최종 결과로 판단합니다.
            else if (data.is_suspicious !== undefined) {
                if (data.is_suspicious) {
                    updateStatus('SUSPICIOUS', 'orange');
                    if (data.attack_cat && data.src_ip && data.dst_ip) {
                        const attackMessage = `공격 감지됨 (종류 : ${htmlEscape(data.attack_cat)} / ${htmlEscape(data.src_ip)} → ${htmlEscape(data.dst_ip)})`;
                        updateMonitoringStatusText(attackMessage);
                    } else {
                        updateMonitoringStatusText("공격 감지됨 (세부 정보 불확실)");
                    }
                } else {
                    if (currentStatusType !== 'orange' && currentStatusType !== 'red') {
                        updateStatus('RUNNING', 'green');
                        updateMonitoringStatusText("정상 상태입니다.");
                    }
                }
            }
            // 그 외의 경우 일반 패킷 정보로 간주합니다.
            else if (Object.keys(data).length > 0) { // keep-alive 패킷 제외
                packetQueue.push(data);
            }

        } catch (e) {
            console.error("Error parsing message or processing data:", e, event.data);
            updateMonitoringStatusText(`데이터 파싱 오류: ${htmlEscape(e.message)}`);
            updateStatus('ERROR', 'red');
            handleStopMonitoring();
        }
    };

    currentEventSource.onerror = (err) => {
        console.error("EventSource failed:", err);

        if (currentEventSource.readyState === EventSource.CLOSED) {
            updateMonitoringStatusText("패킷 스트림 연결이 종료되었습니다.");
            updateStatus('STOPPED', 'red');
        } else {
            updateMonitoringStatusText("패킷 스트림 연결 오류 발생. 콘솔을 확인하세요.");
            updateStatus('ERROR', 'red');
        }
        handleStopMonitoring();
    };
};

/**
 * 10. Start Monitoring Handler (`handleStartMonitoring`)
 */
const handleStartMonitoring = () => {
    if (currentEventSource && currentEventSource.readyState !== EventSource.CLOSED) {
        console.log("모니터링이 이미 실행 중입니다.");
        return;
    }
    updateMonitoringStatusText("패킷 스트림 연결 중...");
    updateStatus('CONNECTING', 'green');
    setupPacketStream();
};

/**
 * 11. Stop Monitoring Handler (`handleStopMonitoring`)
 */
const handleStopMonitoring = async () => {
    if (currentEventSource) {
        currentEventSource.close();
        currentEventSource = null;
    }

    try {
        const response = await fetch(MONITORING_CONFIG.API_ENDPOINTS.STOP_MONITORING, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' }
        });
        const result = await response.json();

        console.log("Backend stop response:", result);
        if (result.status === "success") {
            updateMonitoringStatusText("서버의 패킷 캡처 프로세스를 중지했습니다.");
        } else {
            updateMonitoringStatusText(`서버 중지 요청 실패: ${htmlEscape(result.message || '알 수 없는 오류')}`);
        }
    } catch (e) {
        console.error("Error during backend stop request:", e);
        updateMonitoringStatusText(`서버 중지 요청 중 오류 발생: ${htmlEscape(e.message)}`);
    }

    updateButtonStates(false);
    updateStatus('IDLE', 'green');
    updateMonitoringStatusText('모니터링을 시작하려면 [시작] 버튼을 눌러주세요');
};

/**
 * 12. Clear Log Handler (`handleClearLog`)
 */
const handleClearLog = () => {
    DOM_ELEMENTS.packetLogTableBody.innerHTML = '';
    updateMonitoringStatusText("로그가 지워졌습니다.");
    DOM_ELEMENTS.logContainer.scrollTop = DOM_ELEMENTS.logContainer.scrollHeight;
};

/**
 * 13. PCAP Download Handler (`handleDownloadPcap`)
 */
const handleDownloadPcap = () => {
    window.location.href = MONITORING_CONFIG.API_ENDPOINTS.DOWNLOAD_PCAP;
};

// --- Event Listener Registration ---
// DOMContentLoaded 이벤트 발생 시 초기 설정 함수 실행
document.addEventListener('DOMContentLoaded', () => {
    // 버튼 이벤트 리스너 등록
    DOM_ELEMENTS.startButton.addEventListener('click', handleStartMonitoring);
    DOM_ELEMENTS.stopButton.addEventListener('click', handleStopMonitoring);
    DOM_ELEMENTS.clearButton.addEventListener('click', handleClearLog);
    DOM_ELEMENTS.downloadButton.addEventListener('click', handleDownloadPcap);

    // 페이지 로드 시 초기 버튼 상태 및 메시지 설정
    updateButtonStates(false);
    updateStatus('IDLE', 'green');
    updateMonitoringStatusText('모니터링을 시작하려면 [시작] 버튼을 눌러주세요');
});
