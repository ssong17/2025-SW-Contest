// static/js/backdoor.js

console.log("----- backdoor.js 파일 로드 및 실행 시작 -----");

const startBackdoorButton = document.getElementById('startBackdoor');
const stopBackdoorButton = document.getElementById('stopBackdoor');
const backdoorTargetLoginUrlInput = document.getElementById('backdoorTargetLoginUrl');
const backdoorStatusMessage = document.getElementById('backdoorStatusMessage');
const backdoorResultsTableBody = document.querySelector('#backdoorResultsTable tbody');
const jwtGuidanceDiv = document.getElementById('jwtGuidance');
const jwtInjectionCodePre = document.getElementById('jwtInjectionCode');
const backdoorLogArea = document.getElementById('backdoorLogArea');

let backdoorEventSource = null; // SSE 연결 객체

// 모달 관련 요소
const backdoorDetailModal = document.getElementById('backdoorDetailModal');
const backdoorModalContent = document.getElementById('backdoorModalContent');
const backdoorCloseButton = document.querySelector('#backdoorDetailModal .close-button');

// 모달 닫기 이벤트 리스너
if (backdoorCloseButton) {
    backdoorCloseButton.onclick = function() {
        backdoorDetailModal.style.display = 'none';
    };
}
if (backdoorDetailModal) {
    window.onclick = function(event) {
        if (event.target == backdoorDetailModal) {
            backdoorDetailModal.style.display = 'none';
        }
    };
}

function showBackdoorDetailModal(data) {
    if (backdoorModalContent && backdoorDetailModal) {
        backdoorModalContent.textContent = JSON.stringify(data, null, 2);
        backdoorDetailModal.style.display = 'block';
    }
}

// "백도어 로그인 시도" 버튼 클릭 이벤트
if (startBackdoorButton) {
    startBackdoorButton.addEventListener('click', async () => {
        const targetLoginUrl = backdoorTargetLoginUrlInput.value;

        if (!targetLoginUrl) {
            backdoorStatusMessage.textContent = '대상 로그인 API URL을 입력해주세요.';
            backdoorStatusMessage.style.color = 'orange';
            return;
        }

        // UI 업데이트
        startBackdoorButton.disabled = true;
        stopBackdoorButton.disabled = false;
        backdoorStatusMessage.textContent = `백도어 로그인 시도 중... (대상: ${targetLoginUrl})`;
        backdoorStatusMessage.style.color = 'white';

        // 이전 결과 초기화
        backdoorResultsTableBody.innerHTML = '';
        backdoorLogArea.innerHTML = '';
        if (jwtGuidanceDiv) {
            jwtGuidanceDiv.style.display = 'none'; // 가이드 숨기기
        }
        const overallStatus = document.getElementById('backdoor-overall-status');
        if (overallStatus) {
            overallStatus.textContent = 'Status: Attemping Backdoor';
            overallStatus.style.backgroundColor = 'orange';
        }

        try {
            const response = await fetch('/backdoor/start', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ target_login_url: targetLoginUrl })
            });
            const data = await response.json();
            if (data.status === 'success') {
                backdoorStatusMessage.textContent = data.message;
                backdoorStatusMessage.style.color = 'green';
                startBackdoorSSEStream(); // SSE 스트림 시작
            } else {
                backdoorStatusMessage.textContent = `오류: ${data.message}`;
                backdoorStatusMessage.style.color = 'red';
                startBackdoorButton.disabled = false;
                stopBackdoorButton.disabled = true;
                if (overallStatus) {
                    overallStatus.textContent = 'Status: Idle';
                    overallStatus.style.backgroundColor = '#6c757d';
                }
            }
        } catch (error) {
            backdoorStatusMessage.textContent = `네트워크 오류: ${error.message}`;
            backdoorStatusMessage.style.color = 'red';
            startBackdoorButton.disabled = false;
            stopBackdoorButton.disabled = true;
            if (overallStatus) {
                overallStatus.textContent = 'Status: Idle';
                overallStatus.style.backgroundColor = '#6c757d';
            }
            console.error('Error starting backdoor attempt:', error);
        }
    });
}

// "중지" 버튼 클릭 이벤트
if (stopBackdoorButton) {
    stopBackdoorButton.addEventListener('click', async () => {
        // UI 업데이트
        stopBackdoorButton.disabled = true;
        backdoorStatusMessage.textContent = '백도어 시도 중지 요청 중...';
        backdoorStatusMessage.style.color = 'orange';

        try {
            const response = await fetch('/backdoor/stop', { method: 'POST' });
            const data = await response.json();
            if (data.status === 'success' || data.status === 'info') {
                backdoorStatusMessage.textContent = data.message;
                backdoorStatusMessage.style.color = 'white';
                if (backdoorEventSource) {
                    backdoorEventSource.close(); // SSE 연결 종료
                    backdoorEventSource = null;
                }
                startBackdoorButton.disabled = false;
                const overallStatus = document.getElementById('backdoor-overall-status');
                if (overallStatus) {
                    overallStatus.textContent = 'Status: Idle';
                    overallStatus.style.backgroundColor = '#6c757d';
                }
            } else {
                backdoorStatusMessage.textContent = `오류: ${data.message}`;
                backdoorStatusMessage.style.color = 'red';
                stopBackdoorButton.disabled = false;
            }
        } catch (error) {
            backdoorStatusMessage.textContent = `네트워크 오류: ${error.message}`;
            backdoorStatusMessage.style.color = 'red';
            stopBackdoorButton.disabled = false;
            console.error('Error stopping backdoor attempt:', error);
        }
    });
}

// SSE 스트림 시작 함수
function startBackdoorSSEStream() {
    if (backdoorEventSource) {
        backdoorEventSource.close();
    }
    backdoorEventSource = new EventSource('/backdoor/stream');

    backdoorEventSource.onmessage = (event) => {
        if (event.data === ':heartbeat' || event.data.trim() === '') {
            return;
        }
        try {
            const message = JSON.parse(event.data);
            handleBackdoorSSEMessage(message);
        } catch (e) {
            console.error("Error parsing SSE message:", e, event.data);
        }
    };

    backdoorEventSource.onerror = (error) => {
        console.error('SSE Error:', error);
        backdoorStatusMessage.textContent = 'SSE 연결 오류 발생. 백도어 시도가 중지되었을 수 있습니다.';
        backdoorStatusMessage.style.color = 'red';
        startBackdoorButton.disabled = false;
        stopBackdoorButton.disabled = true;
        const overallStatus = document.getElementById('backdoor-overall-status');
        if (overallStatus) {
            overallStatus.textContent = 'Status: Idle';
            overallStatus.style.backgroundColor = '#6c757d';
        }
        if (backdoorEventSource) {
            backdoorEventSource.close();
            backdoorEventSource = null;
        }
    };
}

// SSE 메시지 처리 함수
function handleBackdoorSSEMessage(message) {
    const overallStatus = document.getElementById('backdoor-overall-status');
    if (message.type === 'status') {
        backdoorStatusMessage.textContent = message.message;
        backdoorStatusMessage.style.color = message.status_type === 'error' ? 'red' : (message.status_type === 'success' ? 'green' : 'white');
        if (message.message === 'completed') {
            startBackdoorButton.disabled = false;
            stopBackdoorButton.disabled = true;
            if (overallStatus) {
                overallStatus.textContent = 'Status: Idle';
                overallStatus.style.backgroundColor = '#6c757d';
            }
            if (backdoorEventSource) {
                backdoorEventSource.close();
                backdoorEventSource = null;
            }
        }
    } else if (message.type === 'backdoor_result') {
        const resultData = message.data;
        const row = backdoorResultsTableBody.insertRow();
        row.insertCell().textContent = new Date(resultData.timestamp).toLocaleTimeString();
        row.insertCell().textContent = resultData.target_url;
        row.insertCell().textContent = resultData.status_code;
        
        const successCell = row.insertCell();
        successCell.textContent = resultData.success ? '성공' : '실패';
        successCell.style.color = resultData.success ? 'green' : 'red';
        successCell.style.fontWeight = 'bold';

        const tokenCell = row.insertCell();
        if (resultData.jwt_token) {
            tokenCell.textContent = resultData.jwt_token.substring(0, 30) + '...';
            tokenCell.title = resultData.jwt_token; // 툴팁으로 전체 토큰 표시
        } else {
            tokenCell.textContent = 'N/A';
        }

        const detailCell = row.insertCell();
        const detailButton = document.createElement('button');
        detailButton.textContent = '상세';
        detailButton.className = 'button small';
        detailButton.onclick = () => showBackdoorDetailModal(resultData);
        detailCell.appendChild(detailButton);

        // JWT 토큰 획득 성공 시 가이드 표시
        if (resultData.success && resultData.jwt_token) {
            if (jwtGuidanceDiv) {
                jwtGuidanceDiv.style.display = 'block';
            }
            if (jwtInjectionCodePre) {
                jwtInjectionCodePre.querySelector('code').textContent = `localStorage.setItem('token', '${resultData.jwt_token}');\nlocation.reload();`;
            }
        }

    } else if (message.type === 'log') {
        const logEntry = message.data;
        const p = document.createElement('p');
        p.textContent = `[${new Date(logEntry.timestamp).toLocaleTimeString()}] [${logEntry.event_type}] ${JSON.stringify(logEntry.details || logEntry)}`;
        backdoorLogArea.appendChild(p);
        backdoorLogArea.scrollTop = backdoorLogArea.scrollHeight; // 스크롤 하단으로 유지
    }
}