// 1. Configuration Constants: Store all configurable values in one place.
//    네이밍 컨벤션: UPPER_SNAKE_CASE (상수)
const MONITORING_CONFIG = {
    MAX_LOG_ENTRIES: 500, // 화면에 표시될 최대 로그 개수 (500개 초과 시 오래된 로그부터 삭제)
    API_ENDPOINTS: {
        STREAM_PACKETS: '/stream_packets',   // 실시간 패킷 데이터를 받아올 서버 주소
        STOP_MONITORING: '/stop_monitoring', // 서버의 패킷 캡처를 중지시킬 주소
        DOWNLOAD_PCAP: '/download_pcap'      // 캡처된 PCAP 파일을 다운로드할 주소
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
    packetStatusSpan: document.getElementById('packetStatus'), // 상단 패킷 상태 표시 span (id="packetStatus")
    monitoringStatusText: document.getElementById('packetStatusText'), // 하단 모니터링 상태 메시지 p (id="monitoringStatusText")

    // Packet Log Table
    packetLogHeader: document.getElementById('packetLogHeader'), // H2 태그 (id="packetLogHeader")
    packetLogTableBody: document.getElementById('packetLogBody') // <tbody> 태그 (id="packetLogBody")
};

// Global variable to hold the EventSource connection.
// 네이밍 컨벤션: camelCase (변수)
let currentEventSource = null;
// packetDisplayNumber 변수는 이제 필요 없습니다. (백엔드에서 번호를 받아오므로)

// --- Utility Functions ---
// 네이밍 컨벤션: camelCase (함수)

/**
 * 3. HTML Escaping Function (`htmlEscape`)
 * 입력된 텍스트의 특수문자를 HTML 엔티티로 변환하여 XSS 공격을 방지합니다.
 * 백엔드에서 보내는 데이터가 이미 안전하다고 보장되지 않는 한, 모든 표시 데이터에 적용하는 것이 좋습니다.
 * @param {string | null | undefined} text - 변환할 문자열.
 * @returns {string} 변환된 문자열, 또는 "N/A".
 */
const htmlEscape = (text) => {
    if (text === null || text === undefined) {
        return "N/A";
    }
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
 * @param {string} statusText - 표시할 상태 텍스트 (예: "상태 : 정상")
 * @param {string} statusType - 상태의 종류 ('normal', 'warning', 'error') -> CSS 클래스에 해당
 */
const updatePacketStatus = (statusText, statusType) => {
    DOM_ELEMENTS.packetStatusSpan.textContent = statusText;

    // 모든 상태 클래스를 제거하고, 현재 상태 타입에 맞는 클래스만 추가
    DOM_ELEMENTS.packetStatusSpan.classList.remove('normal', 'warning', 'error');
    DOM_ELEMENTS.packetStatusSpan.classList.add(statusType);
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
    // 모든 데이터는 백엔드에서 받아온 필드 이름을 직접 사용합니다.
    // 필드 이름은 백엔드 API 응답과 정확히 일치해야 합니다.
    // 예시: 백엔드에서 'No'를 'packet_number'로 보낸다면 packetData.packet_number 사용.
    // 여기서는 예시로 가장 직관적인 이름을 사용했습니다.
    return [
        htmlEscape(packetData.no),       // No (예: packetData.packet_number)
        htmlEscape(packetData.time),     // Time (예: packetData.timestamp_str, "00:00:00.000" 형태)
        htmlEscape(packetData.src_ip),   // Src IP (예: packetData.src_ip_with_port)
        htmlEscape(packetData.dst_ip),   // Dst IP (예: packetData.dst_ip_with_port)
        htmlEscape(packetData.protocol), // Protocol
        htmlEscape(packetData.length),   // Length
        htmlEscape(packetData.info)      // Info (예: packetData.detailed_info)
    ];
};

/**
 * 8. 새로운 패킷 데이터를 테이블에 추가하는 함수
 * @param {string[]} rowData - 테이블 한 행에 들어갈 데이터 배열
 */
const addPacketRowToTable = (rowData) => {
    const tableRow = document.createElement('tr'); // 새로운 <tr> 요소를 만듭니다.
    tableRow.classList.add('packet-entry'); // CSS 스타일링을 위한 클래스 추가 (케밥 케이스)

    rowData.forEach(item => {
        const tableData = document.createElement('td');
        tableData.innerHTML = item; // 이미 htmlEscape 처리된 데이터가 들어온다고 가정
        tableRow.appendChild(tableData);
    });

    DOM_ELEMENTS.packetLogTableBody.appendChild(tableRow);

    // 로그 개수가 최대 설정값(MONITORING_CONFIG.MAX_LOG_ENTRIES)을 초과하면,
    // 가장 오래된 행(첫 번째 자식 <tr>)을 제거합니다.
    if (DOM_ELEMENTS.packetLogTableBody.children.length > MONITORING_CONFIG.MAX_LOG_ENTRIES) {
        DOM_ELEMENTS.packetLogTableBody.removeChild(DOM_ELEMENTS.packetLogTableBody.firstChild);
    }

    // 스크롤을 항상 가장 아래로 이동시켜 최신 패킷이 보이도록 합니다.
    DOM_ELEMENTS.packetLogTableBody.scrollTop = DOM_ELEMENTS.packetLogTableBody.scrollHeight;
};

/**
 * 9. 서버와의 SSE (Server-Sent Events) 연결을 설정하고 관리하는 함수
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
        // packetDisplayNumber 초기화 로직은 이제 필요 없습니다.

        DOM_ELEMENTS.packetLogTableBody.innerHTML = ''; // 테이블 내용 비우기

        // 상단/하단 상태 메시지 업데이트
        updatePacketStatus('상태 : 정상', 'normal');
        updateMonitoringStatusText("실시간 패킷 모니터링이 시작되었습니다.");
    };

    currentEventSource.onmessage = (event) => {
        try {
            const data = JSON.parse(event.data);

            if (data.error) {
                updateMonitoringStatusText(`오류: ${htmlEscape(data.error)}`);
                updatePacketStatus('상태 : 오류', 'error');
                handleStopMonitoring();
                return;
            }

            const rowData = formatPacketToRowData(data);
            addPacketRowToTable(rowData); // 테이블에 행 추가

            // TODO: 패킷 데이터 분석 후 "안전" 또는 "위험" 판단 로직 추가 (필요 시)
            // 백엔드에서 위험 플래그(예: data.is_suspicious)를 보낸다면:
            // if (data.is_suspicious) {
            //     updatePacketStatus('상태 : 위험 감지!', 'warning'); // 또는 'error'
            // } else {
            //     // 현재 상태가 이미 'warning' 또는 'error'가 아니라면 'normal'로 유지
            //     if (DOM_ELEMENTS.packetStatusSpan.classList.contains('normal')) {
            //         updatePacketStatus('상태 : 정상', 'normal');
            //     }
            // }

        } catch (e) {
            console.error("Error parsing message or processing data:", e, event.data);
            updateMonitoringStatusText(`데이터 파싱 오류: ${htmlEscape(e.data)}`);
            updatePacketStatus('상태 : 오류', 'error');
        }
    };

    currentEventSource.onerror = (err) => {
        console.error("EventSource failed:", err);

        if (currentEventSource.readyState === EventSource.CLOSED) {
            updateMonitoringStatusText("패킷 스트림 연결이 종료되었습니다.");
            updatePacketStatus('상태 : 종료', 'error'); // 종료는 오류와 유사하게 빨간색으로 표시
        } else {
            updateMonitoringStatusText("패킷 스트림 연결 오류 발생. 콘솔을 확인하세요.");
            updatePacketStatus('상태 : 오류', 'error');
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
    updatePacketStatus('상태 : 연결 중...', 'normal'); // 연결 중일 때는 일단 정상 계열 색상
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
    updateMonitoringStatusText("모니터링을 시작하려면 [시작] 버튼을 눌러주세요");
    updatePacketStatus('상태 : 대기 중', 'normal');
};

/**
 * 12. Clear Log Handler (`handleClearLog`)
 */
const handleClearLog = () => {
    DOM_ELEMENTS.packetLogTableBody.innerHTML = ''; // 테이블 내용 전체 비우기
    // packetDisplayNumber 초기화 로직은 이제 필요 없습니다.
    updateMonitoringStatusText("로그가 지워졌습니다.");
    DOM_ELEMENTS.packetLogTableBody.scrollTop = DOM_ELEMENTS.packetLogTableBody.scrollHeight;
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
    updatePacketStatus('상태 : 대기 중', 'normal');
    updateMonitoringStatusText('모니터링을 시작하려면 [시작] 버튼을 눌러주세요');
});