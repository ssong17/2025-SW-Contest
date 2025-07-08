// static/js/analysis.js

console.log("----- analysis.js 파일 로드 및 실행 시작 -----");

const startAnalysisButton = document.getElementById('startAnalysis');
const stopAnalysisButton = document.getElementById('stopAnalysis');
const analysisTargetUrlInput = document.getElementById('analysisTargetUrl');
const analysisScanTypeSelect = document.getElementById('analysisScanType');
const analysisStatusMessage = document.getElementById('analysisStatusMessage');
const pathResultsTableBody = document.querySelector('#pathResultsTable tbody');
const vulnerabilityResultsTableBody = document.querySelector('#vulnerabilityResultsTable tbody');
const techResultsTableBody = document.querySelector('#techResultsTable tbody');
const analysisLogArea = document.getElementById('analysisLogArea');

console.log("startAnalysisButton 값:", startAnalysisButton); // 디버깅용

let analysisEventSource = null; // SSE 연결 객체

// 모달 관련 요소 (reconnaissance와 별도로 관리)
const analysisDetailModal = document.getElementById('analysisDetailModal');
const analysisModalContent = document.getElementById('analysisModalContent');
const analysisCloseButton = document.querySelector('#analysisDetailModal .close-button');

// 모달 닫기 이벤트 리스너
if (analysisCloseButton) {
    analysisCloseButton.onclick = function() {
        analysisDetailModal.style.display = 'none';
    };
}
if (analysisDetailModal) {
    window.onclick = function(event) {
        if (event.target == analysisDetailModal) {
            analysisDetailModal.style.display = 'none';
        }
    };
}

function showAnalysisDetailModal(data) {
    if (analysisModalContent && analysisDetailModal) {
        analysisModalContent.textContent = JSON.stringify(data, null, 2);
        analysisDetailModal.style.display = 'block';
    }
}


// "분석 시작" 버튼 클릭 이벤트
if (startAnalysisButton) {
    console.log("분석 시작 버튼 요소를 찾았습니다:", startAnalysisButton);
    startAnalysisButton.addEventListener('click', async () => {
        console.log("분석 시작 버튼 클릭됨!");
        const targetUrl = analysisTargetUrlInput.value;
        const scanType = analysisScanTypeSelect.value;
        if (!targetUrl) {
            analysisStatusMessage.textContent = '대상 URL을 입력해주세요.';
            analysisStatusMessage.style.color = 'orange';
            return;
        }

        // UI 업데이트
        startAnalysisButton.disabled = true;
        stopAnalysisButton.disabled = false;
        analysisStatusMessage.textContent = `"${scanType}" 분석 시작 중...`;
        analysisStatusMessage.style.color = 'white';

        // 이전 결과 초기화
        pathResultsTableBody.innerHTML = '';
        vulnerabilityResultsTableBody.innerHTML = '';
        techResultsTableBody.innerHTML = '';
        analysisLogArea.innerHTML = '';
        const overallStatus = document.getElementById('analysis-overall-status');
        if (overallStatus) {
            overallStatus.textContent = 'Status: Analysis Running';
            overallStatus.style.backgroundColor = 'orange';
        }

        try {
            const response = await fetch('/analysis/start', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ target_url: targetUrl, scan_type: scanType })
            });
            const data = await response.json();
            if (data.status === 'success') {
                analysisStatusMessage.textContent = data.message;
                analysisStatusMessage.style.color = 'green';
                startAnalysisSSEStream(); // SSE 스트림 시작
            } else {
                analysisStatusMessage.textContent = `오류: ${data.message}`;
                analysisStatusMessage.style.color = 'red';
                startAnalysisButton.disabled = false;
                stopAnalysisButton.disabled = true;
                if (overallStatus) {
                    overallStatus.textContent = 'Status: Idle';
                    overallStatus.style.backgroundColor = '#6c757d';
                }
            }
        } catch (error) {
            analysisStatusMessage.textContent = `네트워크 오류: ${error.message}`;
            analysisStatusMessage.style.color = 'red';
            startAnalysisButton.disabled = false;
            stopAnalysisButton.disabled = true;
            if (overallStatus) {
                overallStatus.textContent = 'Status: Idle';
                overallStatus.style.backgroundColor = '#6c757d';
            }
            console.error('Error starting analysis:', error);
        }
    });
} else {
    console.error("오류: 'startAnalysis' 버튼 요소를 찾을 수 없습니다.");
}

// "분석 중지" 버튼 클릭 이벤트
if (stopAnalysisButton) {
    stopAnalysisButton.addEventListener('click', async () => {
        // UI 업데이트
        stopAnalysisButton.disabled = true;
        analysisStatusMessage.textContent = '분석 중지 요청 중...';
        analysisStatusMessage.style.color = 'orange';

        try {
            const response = await fetch('/analysis/stop', { method: 'POST' });
            const data = await response.json();
            if (data.status === 'success' || data.status === 'info') {
                analysisStatusMessage.textContent = data.message;
                analysisStatusMessage.style.color = 'white';
                if (analysisEventSource) {
                    analysisEventSource.close(); // SSE 연결 종료
                    analysisEventSource = null;
                }
                startAnalysisButton.disabled = false;
                const overallStatus = document.getElementById('analysis-overall-status');
                if (overallStatus) {
                    overallStatus.textContent = 'Status: Idle';
                    overallStatus.style.backgroundColor = '#6c757d';
                }
            } else {
                analysisStatusMessage.textContent = `오류: ${data.message}`;
                analysisStatusMessage.style.color = 'red';
                stopAnalysisButton.disabled = false;
            }
        } catch (error) {
            analysisStatusMessage.textContent = `네트워크 오류: ${error.message}`;
            analysisStatusMessage.style.color = 'red';
            stopAnalysisButton.disabled = false;
            console.error('Error stopping analysis:', error);
        }
    });
}

// SSE 스트림 시작 함수
function startAnalysisSSEStream() {
    if (analysisEventSource) {
        analysisEventSource.close();
    }
    analysisEventSource = new EventSource('/analysis/stream');

    analysisEventSource.onmessage = (event) => {
        if (event.data === ':heartbeat' || event.data.trim() === '') {
            return;
        }
        try {
            const message = JSON.parse(event.data);
            handleAnalysisSSEMessage(message);
        } catch (e) {
            console.error("Error parsing SSE message:", e, event.data);
        }
    };

    analysisEventSource.onerror = (error) => {
        console.error('SSE Error:', error);
        analysisStatusMessage.textContent = 'SSE 연결 오류 발생. 분석이 중지되었을 수 있습니다.';
        analysisStatusMessage.style.color = 'red';
        startAnalysisButton.disabled = false;
        stopAnalysisButton.disabled = true;
        const overallStatus = document.getElementById('analysis-overall-status');
        if (overallStatus) {
            overallStatus.textContent = 'Status: Idle';
            overallStatus.style.backgroundColor = '#6c757d';
        }
        if (analysisEventSource) {
            analysisEventSource.close();
            analysisEventSource = null;
        }
    };
}

// SSE 메시지 처리 함수
function handleAnalysisSSEMessage(message) {
    const overallStatus = document.getElementById('analysis-overall-status');
    if (message.type === 'status') {
        analysisStatusMessage.textContent = message.message;
        analysisStatusMessage.style.color = message.status_type === 'error' ? 'red' : (message.status_type === 'success' ? 'green' : 'white');
        if (message.message === 'completed') {
            startAnalysisButton.disabled = false;
            stopAnalysisButton.disabled = true;
            if (overallStatus) {
                overallStatus.textContent = 'Status: Idle';
                overallStatus.style.backgroundColor = '#6c757d';
            }
            if (analysisEventSource) {
                analysisEventSource.close();
                analysisEventSource = null;
            }
        }
    } else if (message.type === 'path_found') {
        const pathData = message.data;
        const row = pathResultsTableBody.insertRow();
        row.insertCell().textContent = new Date(pathData.timestamp).toLocaleTimeString();
        const urlCell = row.insertCell();
        urlCell.textContent = pathData.url;
        urlCell.style.textDecoration = 'underline';
        urlCell.style.cursor = 'pointer';
        urlCell.onclick = () => showAnalysisDetailModal(pathData);
        row.insertCell().textContent = pathData.status_code;
        row.insertCell().textContent = pathData.body_length;
    } else if (message.type === 'vulnerability') {
        const vulnData = message.data;
        const row = vulnerabilityResultsTableBody.insertRow();
        row.insertCell().textContent = new Date(vulnData.timestamp).toLocaleTimeString();
        const urlCell = row.insertCell();
        urlCell.textContent = vulnData.url;
        urlCell.style.textDecoration = 'underline';
        urlCell.style.cursor = 'pointer';
        urlCell.onclick = () => showAnalysisDetailModal(vulnData);
        row.insertCell().textContent = vulnData.vulnerability_type;
        const detectedCell = row.insertCell();
        detectedCell.textContent = vulnData.detected ? '✅ Yes' : '❌ No';
        detectedCell.style.color = vulnData.detected ? 'green' : 'red';
        row.insertCell().textContent = vulnData.response_code;
        row.insertCell().textContent = vulnData.payload_used.substring(0, 50) + (vulnData.payload_used.length > 50 ? '...' : ''); // Payload snippet
    } else if (message.type === 'technology_found') {
        const techData = message.data;
        const row = techResultsTableBody.insertRow();
        row.insertCell().textContent = new Date(techData.timestamp).toLocaleTimeString();
        const urlCell = row.insertCell();
        urlCell.textContent = techData.url;
        urlCell.style.textDecoration = 'underline';
        urlCell.style.cursor = 'pointer';
        urlCell.onclick = () => showAnalysisDetailModal(techData);
        row.insertCell().textContent = techData.technology;
        row.insertCell().textContent = techData.status_code;
        row.insertCell().textContent = techData.confidence;
    } else if (message.type === 'log') {
        const logEntry = message.data;
        const p = document.createElement('p');
        p.textContent = `[${new Date(logEntry.timestamp).toLocaleTimeString()}] [${logEntry.event_type}] ${JSON.stringify(logEntry.details || logEntry)}`;
        analysisLogArea.appendChild(p);
        analysisLogArea.scrollTop = analysisLogArea.scrollHeight;
    }
}