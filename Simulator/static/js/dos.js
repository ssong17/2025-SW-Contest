// static/js/dos.js

console.log("----- dos.js 파일 로드 및 실행 시작 -----");

const startDosButton = document.getElementById('startDos');
const stopDosButton = document.getElementById('stopDos');
const dosTargetUrlInput = document.getElementById('dosTargetUrl');
const concurrentRequestsInput = document.getElementById('concurrentRequests');
const attackDurationInput = document.getElementById('attackDuration');
const dosStatusMessage = document.getElementById('dosStatusMessage');
const totalRequestsSpan = document.getElementById('totalRequests');
const successfulRequestsSpan = document.getElementById('successfulRequests');
const errorRequestsSpan = document.getElementById('errorRequests');
const dosLogArea = document.getElementById('dosLogArea');

let dosEventSource = null; // SSE 연결 객체

// 모달 관련 요소 (필요하다면 활성화)
const dosDetailModal = document.getElementById('dosDetailModal');
const dosModalContent = document.getElementById('dosModalContent');
const dosCloseButton = document.querySelector('#dosDetailModal .close-button');

// 모달 닫기 이벤트 리스너 (필요하다면 활성화)
/*
if (dosCloseButton) {
    dosCloseButton.onclick = function() {
        dosDetailModal.style.display = 'none';
    };
}
if (dosDetailModal) {
    window.onclick = function(event) {
        if (event.target == dosDetailModal) {
            dosDetailModal.style.display = 'none';
        }
    };
}

function showDosDetailModal(data) {
    if (dosModalContent && dosDetailModal) {
        dosModalContent.textContent = JSON.stringify(data, null, 2);
        dosDetailModal.style.display = 'block';
    }
}
*/

// "DoS 공격 시작" 버튼 클릭 이벤트
if (startDosButton) {
    startDosButton.addEventListener('click', async () => {
        const targetUrl = dosTargetUrlInput.value;
        const concurrentRequests = parseInt(concurrentRequestsInput.value, 10);
        const attackDuration = parseInt(attackDurationInput.value, 10);

        if (!targetUrl) {
            dosStatusMessage.textContent = '대상 URL을 입력해주세요.';
            dosStatusMessage.style.color = 'orange';
            return;
        }
        if (isNaN(concurrentRequests) || concurrentRequests <= 0) {
            dosStatusMessage.textContent = '유효한 동시 요청 수를 입력해주세요 (1 이상).';
            dosStatusMessage.style.color = 'orange';
            return;
        }
        if (isNaN(attackDuration) || attackDuration < 0) {
            dosStatusMessage.textContent = '유효한 공격 지속 시간을 입력해주세요 (0 이상).';
            dosStatusMessage.style.color = 'orange';
            return;
        }

        // UI 업데이트
        startDosButton.disabled = true;
        stopDosButton.disabled = false;
        dosStatusMessage.textContent = `DoS 공격 시작 중... (대상: ${targetUrl}, 동시: ${concurrentRequests}, 시간: ${attackDuration}s)`;
        dosStatusMessage.style.color = 'white';

        // 이전 결과 초기화
        totalRequestsSpan.textContent = '0';
        successfulRequestsSpan.textContent = '0';
        errorRequestsSpan.textContent = '0';
        dosLogArea.innerHTML = '';
        const overallStatus = document.getElementById('dos-overall-status');
        if (overallStatus) {
            overallStatus.textContent = 'Status: DoS Running';
            overallStatus.style.backgroundColor = 'orange';
        }

        try {
            const response = await fetch('/dos/start', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    target_url: targetUrl,
                    concurrent_requests: concurrentRequests,
                    duration: attackDuration
                })
            });
            const data = await response.json();
            if (data.status === 'success') {
                dosStatusMessage.textContent = data.message;
                dosStatusMessage.style.color = 'green';
                startDosSSEStream(); // SSE 스트림 시작
            } else {
                dosStatusMessage.textContent = `오류: ${data.message}`;
                dosStatusMessage.style.color = 'red';
                startDosButton.disabled = false;
                stopDosButton.disabled = true;
                if (overallStatus) {
                    overallStatus.textContent = 'Status: Idle';
                    overallStatus.style.backgroundColor = '#6c757d';
                }
            }
        } catch (error) {
            dosStatusMessage.textContent = `네트워크 오류: ${error.message}`;
            dosStatusMessage.style.color = 'red';
            startDosButton.disabled = false;
            stopDosButton.disabled = true;
            if (overallStatus) {
                overallStatus.textContent = 'Status: Idle';
                overallStatus.style.backgroundColor = '#6c757d';
            }
            console.error('Error starting DoS:', error);
        }
    });
}

// "DoS 공격 중지" 버튼 클릭 이벤트
if (stopDosButton) {
    stopDosButton.addEventListener('click', async () => {
        // UI 업데이트
        stopDosButton.disabled = true;
        dosStatusMessage.textContent = 'DoS 공격 중지 요청 중...';
        dosStatusMessage.style.color = 'orange';

        try {
            const response = await fetch('/dos/stop', { method: 'POST' });
            const data = await response.json();
            if (data.status === 'success' || data.status === 'info') {
                dosStatusMessage.textContent = data.message;
                dosStatusMessage.style.color = 'white';
                if (dosEventSource) {
                    dosEventSource.close(); // SSE 연결 종료
                    dosEventSource = null;
                }
                startDosButton.disabled = false;
                const overallStatus = document.getElementById('dos-overall-status');
                if (overallStatus) {
                    overallStatus.textContent = 'Status: Idle';
                    overallStatus.style.backgroundColor = '#6c757d';
                }
            } else {
                dosStatusMessage.textContent = `오류: ${data.message}`;
                dosStatusMessage.style.color = 'red';
                stopDosButton.disabled = false;
            }
        } catch (error) {
            dosStatusMessage.textContent = `네트워크 오류: ${error.message}`;
            dosStatusMessage.style.color = 'red';
            stopDosButton.disabled = false;
            console.error('Error stopping DoS:', error);
        }
    });
}

// SSE 스트림 시작 함수
function startDosSSEStream() {
    if (dosEventSource) {
        dosEventSource.close();
    }
    dosEventSource = new EventSource('/dos/stream');

    dosEventSource.onmessage = (event) => {
        if (event.data === ':heartbeat' || event.data.trim() === '') {
            return;
        }
        try {
            const message = JSON.parse(event.data);
            handleDosSSEMessage(message);
        } catch (e) {
            console.error("Error parsing SSE message:", e, event.data);
        }
    };

    dosEventSource.onerror = (error) => {
        console.error('SSE Error:', error);
        dosStatusMessage.textContent = 'SSE 연결 오류 발생. DoS 공격이 중지되었을 수 있습니다.';
        dosStatusMessage.style.color = 'red';
        startDosButton.disabled = false;
        stopDosButton.disabled = true;
        const overallStatus = document.getElementById('dos-overall-status');
        if (overallStatus) {
            overallStatus.textContent = 'Status: Idle';
            overallStatus.style.backgroundColor = '#6c757d';
        }
        if (dosEventSource) {
            dosEventSource.close();
            dosEventSource = null;
        }
    };
}

// SSE 메시지 처리 함수
function handleDosSSEMessage(message) {
    const overallStatus = document.getElementById('dos-overall-status');
    if (message.type === 'status') {
        dosStatusMessage.textContent = message.message;
        dosStatusMessage.style.color = message.status_type === 'error' ? 'red' : (message.status_type === 'success' ? 'green' : 'white');
        if (message.message === 'completed') {
            startDosButton.disabled = false;
            stopDosButton.disabled = true;
            if (overallStatus) {
                overallStatus.textContent = 'Status: Idle';
                overallStatus.style.backgroundColor = '#6c757d';
            }
            if (dosEventSource) {
                dosEventSource.close();
                dosEventSource = null;
            }
        }
    } else if (message.type === 'counts_update') {
        const counts = message.data;
        totalRequestsSpan.textContent = counts.total;
        successfulRequestsSpan.textContent = counts.success;
        errorRequestsSpan.textContent = counts.error;
    } else if (message.type === 'log') {
        const logEntry = message.data;
        const p = document.createElement('p');
        p.textContent = `[${new Date(logEntry.timestamp).toLocaleTimeString()}] [${logEntry.event_type}] ${JSON.stringify(logEntry.details || logEntry)}`;
        dosLogArea.appendChild(p);
        dosLogArea.scrollTop = dosLogArea.scrollHeight; // 스크롤 하단으로 유지
    }
}

// 초기 로드 시 DoS 상태 확인 (선택 사항)
// window.addEventListener('load', async () => {
//     try {
//         const response = await fetch('/dos/status');
//         const data = await response.json();
//         const overallStatus = document.getElementById('dos-overall-status');
//         if (data.status === 'running') {
//             startDosButton.disabled = true;
//             stopDosButton.disabled = false;
//             dosStatusMessage.textContent = 'DoS 공격이 이미 실행 중입니다.';
//             dosStatusMessage.style.color = 'orange';
//             if (overallStatus) {
//                 overallStatus.textContent = 'Status: DoS Running';
//                 overallStatus.style.backgroundColor = 'orange';
//             }
//             startDosSSEStream();
//         } else {
//             startDosButton.disabled = false;
//             stopDosButton.disabled = true;
//             dosStatusMessage.textContent = 'DoS 공격을 시작해 주세요.';
//             dosStatusMessage.style.color = 'white';
//             if (overallStatus) {
//                 overallStatus.textContent = 'Status: Idle';
//                 overallStatus.style.backgroundColor = '#6c757d';
//             }
//         }
//     } catch (error) {
//         console.error('Failed to get DoS status:', error);
//         dosStatusMessage.textContent = 'DoS 상태를 가져오는데 실패했습니다.';
//         dosStatusMessage.style.color = 'red';
//     }
// });