// static/js/reconnaissance.js
console.log("----- reconnaissance.js 파일 로드 및 실행 시작 -----"); // 이 메시지가 꼭 있어야 합니다.

const startButton = document.getElementById('startRecon');
const stopButton = document.getElementById('stopRecon');
const targetUrlInput = document.getElementById('targetUrl');
const reconStatusMessage = document.getElementById('reconStatusMessage');
const urlResultsTableBody = document.querySelector('#urlResultsTable tbody');
const formResultsTableBody = document.querySelector('#formResultsTable tbody');
const headerResultsTableBody = document.querySelector('#headerResultsTable tbody');
const reconLogArea = document.getElementById('reconLogArea');

console.log("startButton 값:", startButton); // 이 메시지가 뜨는지 확인!

let eventSource = null; // SSE 연결 객체

// 모달 관련 요소
const detailModal = document.getElementById('detailModal');
const modalContent = document.getElementById('modalContent');
const closeButton = document.querySelector('.modal .close-button');

// 모달 닫기 이벤트 리스너
if (closeButton) {
    closeButton.onclick = function() {
        detailModal.style.display = 'none';
    };
}
if (detailModal) {
    window.onclick = function(event) {
        if (event.target == detailModal) {
            detailModal.style.display = 'none';
        }
    };
}


function showDetailModal(data) {
    if (modalContent && detailModal) {
        modalContent.textContent = JSON.stringify(data, null, 2);
        detailModal.style.display = 'block';
    }
}


// "정찰 시작" 버튼 클릭 이벤트
if (startButton) {
    console.log("정찰 시작 버튼 요소를 찾았습니다:", startButton); // 디버깅 메시지 유지
    startButton.addEventListener('click', async () => {
        console.log("정찰 시작 버튼 클릭됨!"); // 디버깅 메시지 유지
        const targetUrl = targetUrlInput.value;
        if (!targetUrl) {
            reconStatusMessage.textContent = '대상 URL을 입력해주세요.';
            reconStatusMessage.style.color = 'orange';
            return;
        }

        // UI 업데이트
        startButton.disabled = true;
        stopButton.disabled = false;
        reconStatusMessage.textContent = '정찰 시작 중...';
        reconStatusMessage.style.color = 'white';

        // 이전 결과 초기화
        urlResultsTableBody.innerHTML = '';
        formResultsTableBody.innerHTML = '';
        headerResultsTableBody.innerHTML = '';
        reconLogArea.innerHTML = '';
        const overallStatus = document.getElementById('overall-status');
        if (overallStatus) {
            overallStatus.textContent = 'Status: Reconnaissance Running';
            overallStatus.style.backgroundColor = 'orange';
        }

        try {
            const response = await fetch('/reconnaissance/start', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ target_url: targetUrl })
            });
            const data = await response.json();
            if (data.status === 'success') {
                reconStatusMessage.textContent = data.message;
                reconStatusMessage.style.color = 'green';
                startSSEStream(); // SSE 스트림 시작
            } else {
                reconStatusMessage.textContent = `오류: ${data.message}`;
                reconStatusMessage.style.color = 'red';
                startButton.disabled = false;
                stopButton.disabled = true;
                if (overallStatus) {
                    overallStatus.textContent = 'Status: Idle';
                    overallStatus.style.backgroundColor = '#6c757d';
                }
            }
        } catch (error) {
            reconStatusMessage.textContent = `네트워크 오류: ${error.message}`;
            reconStatusMessage.style.color = 'red';
            startButton.disabled = false;
            stopButton.disabled = true;
            if (overallStatus) {
                overallStatus.textContent = 'Status: Idle';
                overallStatus.style.backgroundColor = '#6c757d';
            }
            console.error('Error starting reconnaissance:', error);
        }
    });
} else {
    console.error("오류: 'startRecon' 버튼 요소를 찾을 수 없습니다."); // 버튼이 없는 경우 디버깅
}


// "정찰 중지" 버튼 클릭 이벤트
if (stopButton) {
    stopButton.addEventListener('click', async () => {
        // UI 업데이트
        stopButton.disabled = true;
        reconStatusMessage.textContent = '정찰 중지 요청 중...';
        reconStatusMessage.style.color = 'orange';

        try {
            const response = await fetch('/reconnaissance/stop', { method: 'POST' });
            const data = await response.json();
            if (data.status === 'success' || data.status === 'info') {
                reconStatusMessage.textContent = data.message;
                reconStatusMessage.style.color = 'white';
                if (eventSource) {
                    eventSource.close(); // SSE 연결 종료
                    eventSource = null;
                }
                startButton.disabled = false;
                const overallStatus = document.getElementById('overall-status');
                if (overallStatus) {
                    overallStatus.textContent = 'Status: Idle';
                    overallStatus.style.backgroundColor = '#6c757d';
                }
            } else {
                reconStatusMessage.textContent = `오류: ${data.message}`;
                reconStatusMessage.style.color = 'red';
                stopButton.disabled = false;
            }
        } catch (error) {
            reconStatusMessage.textContent = `네트워크 오류: ${error.message}`;
            reconStatusMessage.style.color = 'red';
            stopButton.disabled = false;
            console.error('Error stopping reconnaissance:', error);
        }
    });
}


// SSE 스트림 시작 함수 (이전과 동일)
function startSSEStream() {
    if (eventSource) {
        eventSource.close();
    }
    eventSource = new EventSource('/reconnaissance/stream');

    eventSource.onmessage = (event) => {
        if (event.data === ':heartbeat' || event.data.trim() === '') {
            return;
        }
        try {
            const message = JSON.parse(event.data);
            handleSSEMessage(message);
        } catch (e) {
            console.error("Error parsing SSE message:", e, event.data);
        }
    };

    eventSource.onerror = (error) => {
        console.error('SSE Error:', error);
        reconStatusMessage.textContent = 'SSE 연결 오류 발생. 정찰이 중지되었을 수 있습니다.';
        reconStatusMessage.style.color = 'red';
        startButton.disabled = false;
        stopButton.disabled = true;
        const overallStatus = document.getElementById('overall-status');
        if (overallStatus) {
            overallStatus.textContent = 'Status: Idle';
            overallStatus.style.backgroundColor = '#6c757d';
        }
        if (eventSource) {
            eventSource.close();
        }
    };
}

// SSE 메시지 처리 함수 (이전과 동일)
function handleSSEMessage(message) {
    const overallStatus = document.getElementById('overall-status');
    if (message.type === 'status') {
        reconStatusMessage.textContent = message.message;
        reconStatusMessage.style.color = message.status_type === 'error' ? 'red' : (message.status_type === 'success' ? 'green' : 'white');
        if (message.message === 'completed') {
             startButton.disabled = false;
             stopButton.disabled = true;
             if (overallStatus) {
                overallStatus.textContent = 'Status: Idle';
                overallStatus.style.backgroundColor = '#6c757d';
             }
             if (eventSource) {
                eventSource.close();
                eventSource = null;
             }
        }
    } else if (message.type === 'url') {
        const urlData = message.data;
        const row = urlResultsTableBody.insertRow();
        row.insertCell().textContent = new Date(urlData.timestamp).toLocaleTimeString();
        const urlCell = row.insertCell();
        urlCell.textContent = urlData.full_url;
        urlCell.style.textDecoration = 'underline';
        urlCell.style.cursor = 'pointer';
        urlCell.onclick = () => showDetailModal(urlData);
        row.insertCell().textContent = urlData.http_response_code;
        row.insertCell().textContent = urlData.http_response_body_length;
    } else if (message.type === 'form') {
        const formData = message.data;
        const row = formResultsTableBody.insertRow();
        row.insertCell().textContent = new Date(formData.timestamp).toLocaleTimeString();
        const actionCell = row.insertCell();
        actionCell.textContent = formData.action_url;
        actionCell.style.textDecoration = 'underline';
        actionCell.style.cursor = 'pointer';
        actionCell.onclick = () => showDetailModal(formData);
        row.insertCell().textContent = formData.method;
        row.insertCell().textContent = formData.input_fields.map(f => f.name).join(', ');
    } else if (message.type === 'header') {
        const headerData = message.data;
        const row = headerResultsTableBody.insertRow();
        row.insertCell().textContent = new Date(headerData.timestamp).toLocaleTimeString();
        const urlCell = row.insertCell();
        urlCell.textContent = headerData.url;
        urlCell.style.textDecoration = 'underline';
        urlCell.style.cursor = 'pointer';
        urlCell.onclick = () => showDetailModal(headerData);
        row.insertCell().textContent = headerData.server;
        row.insertCell().textContent = headerData.x_powered_by;
        row.insertCell().textContent = headerData.content_type;
    } else if (message.type === 'log') {
        const logEntry = message.data;
        const p = document.createElement('p');
        p.textContent = `[${new Date(logEntry.timestamp).toLocaleTimeString()}] [${logEntry.event_type}] ${JSON.stringify(logEntry.details || logEntry)}`;
        reconLogArea.appendChild(p);
        reconLogArea.scrollTop = reconLogArea.scrollHeight;
    }
}