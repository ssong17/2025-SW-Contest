// static/js/fuzzer.js

console.log("----- fuzzer.js 파일 로드 및 실행 시작 -----");

const startFuzzerButton = document.getElementById('startFuzzer');
const stopFuzzerButton = document.getElementById('stopFuzzer');
const fuzzerTargetUrlInput = document.getElementById('fuzzerTargetUrl');
const fuzzerMethodSelect = document.getElementById('fuzzerMethod');
const fuzzLocationSelect = document.getElementById('fuzzLocation');
const fuzzerParameterNameInput = document.getElementById('fuzzerParameterName');
const fuzzerConcurrentRequestsInput = document.getElementById('fuzzerConcurrentRequests');
const fuzzerStatusMessage = document.getElementById('fuzzerStatusMessage');

const fuzzerTotalAttemptsSpan = document.getElementById('fuzzerTotalAttempts');
const fuzzerSuccessfulResponsesSpan = document.getElementById('fuzzerSuccessfulResponses');
const fuzzerErrorResponsesSpan = document.getElementById('fuzzerErrorResponses');
const fuzzerInterestingResponsesSpan = document.getElementById('fuzzerInterestingResponses');
const fuzzerResultsTableBody = document.querySelector('#fuzzerResultsTable tbody');
const fuzzerLogArea = document.getElementById('fuzzerLogArea');

let fuzzerEventSource = null; // SSE 연결 객체

// 모달 관련 요소
const fuzzerDetailModal = document.getElementById('fuzzerDetailModal');
const fuzzerModalContent = document.getElementById('fuzzerModalContent');
const fuzzerCloseButton = document.querySelector('#fuzzerDetailModal .close-button');

// 모달 닫기 이벤트 리스너
if (fuzzerCloseButton) {
    fuzzerCloseButton.onclick = function() {
        fuzzerDetailModal.style.display = 'none';
    };
}
if (fuzzerDetailModal) {
    window.onclick = function(event) {
        if (event.target == fuzzerDetailModal) {
            fuzzerDetailModal.style.display = 'none';
        }
    };
}

function showFuzzerDetailModal(data) {
    if (fuzzerModalContent && fuzzerDetailModal) {
        fuzzerModalContent.textContent = JSON.stringify(data, null, 2);
        fuzzerDetailModal.style.display = 'block';
    }
}

// "퍼징 시작" 버튼 클릭 이벤트
if (startFuzzerButton) {
    startFuzzerButton.addEventListener('click', async () => {
        const targetUrl = fuzzerTargetUrlInput.value;
        const method = fuzzerMethodSelect.value;
        const fuzzLocation = fuzzLocationSelect.value;
        const parameterName = fuzzerParameterNameInput.value;
        const concurrentRequests = parseInt(fuzzerConcurrentRequestsInput.value, 10);

        if (!targetUrl) {
            fuzzerStatusMessage.textContent = '대상 URL을 입력해주세요.';
            fuzzerStatusMessage.style.color = 'orange';
            return;
        }
        if (!parameterName && (fuzzLocation === 'query_param' || fuzzLocation === 'post_body_form' || fuzzLocation === 'post_body_json')) {
             fuzzerStatusMessage.textContent = '퍼징할 파라미터 이름을 입력해주세요.';
             fuzzerStatusMessage.style.color = 'orange';
             return;
        }
        if (isNaN(concurrentRequests) || concurrentRequests <= 0) {
            fuzzerStatusMessage.textContent = '유효한 동시 요청 수를 입력해주세요 (1 이상).';
            fuzzerStatusMessage.style.color = 'orange';
            return;
        }

        // UI 업데이트
        startFuzzerButton.disabled = true;
        stopFuzzerButton.disabled = false;
        fuzzerStatusMessage.textContent = `퍼징 시작 중... (대상: ${targetUrl}, 메서드: ${method}, 위치: ${fuzzLocation}, 파라미터: ${parameterName})`;
        fuzzerStatusMessage.style.color = 'white';

        // 이전 결과 초기화
        fuzzerTotalAttemptsSpan.textContent = '0';
        fuzzerSuccessfulResponsesSpan.textContent = '0';
        fuzzerErrorResponsesSpan.textContent = '0';
        fuzzerInterestingResponsesSpan.textContent = '0';
        fuzzerResultsTableBody.innerHTML = '';
        fuzzerLogArea.innerHTML = '';
        const overallStatus = document.getElementById('fuzzer-overall-status');
        if (overallStatus) {
            overallStatus.textContent = 'Status: Fuzzing Running';
            overallStatus.style.backgroundColor = 'orange';
        }

        try {
            const response = await fetch('/fuzzer/start', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    target_url: targetUrl,
                    method: method,
                    fuzz_location: fuzzLocation,
                    parameter_name: parameterName,
                    concurrent_requests: concurrentRequests
                })
            });
            const data = await response.json();
            if (data.status === 'success') {
                fuzzerStatusMessage.textContent = data.message;
                fuzzerStatusMessage.style.color = 'green';
                startFuzzerSSEStream(); // SSE 스트림 시작
            } else {
                fuzzerStatusMessage.textContent = `오류: ${data.message}`;
                fuzzerStatusMessage.style.color = 'red';
                startFuzzerButton.disabled = false;
                stopFuzzerButton.disabled = true;
                if (overallStatus) {
                    overallStatus.textContent = 'Status: Idle';
                    overallStatus.style.backgroundColor = '#6c757d';
                }
            }
        } catch (error) {
            fuzzerStatusMessage.textContent = `네트워크 오류: ${error.message}`;
            fuzzerStatusMessage.style.color = 'red';
            startFuzzerButton.disabled = false;
            stopFuzzerButton.disabled = true;
            if (overallStatus) {
                overallStatus.textContent = 'Status: Idle';
                overallStatus.style.backgroundColor = '#6c757d';
            }
            console.error('Error starting fuzzer:', error);
        }
    });
}

// "퍼징 중지" 버튼 클릭 이벤트
if (stopFuzzerButton) {
    stopFuzzerButton.addEventListener('click', async () => {
        // UI 업데이트
        stopFuzzerButton.disabled = true;
        fuzzerStatusMessage.textContent = '퍼징 중지 요청 중...';
        fuzzerStatusMessage.style.color = 'orange';

        try {
            const response = await fetch('/fuzzer/stop', { method: 'POST' });
            const data = await response.json();
            if (data.status === 'success' || data.status === 'info') {
                fuzzerStatusMessage.textContent = data.message;
                fuzzerStatusMessage.style.color = 'white';
                if (fuzzerEventSource) {
                    fuzzerEventSource.close(); // SSE 연결 종료
                    fuzzerEventSource = null;
                }
                startFuzzerButton.disabled = false;
                const overallStatus = document.getElementById('fuzzer-overall-status');
                if (overallStatus) {
                    overallStatus.textContent = 'Status: Idle';
                    overallStatus.style.backgroundColor = '#6c757d';
                }
            } else {
                fuzzerStatusMessage.textContent = `오류: ${data.message}`;
                fuzzerStatusMessage.style.color = 'red';
                stopFuzzerButton.disabled = false;
            }
        } catch (error) {
            fuzzerStatusMessage.textContent = `네트워크 오류: ${error.message}`;
            fuzzerStatusMessage.style.color = 'red';
            stopFuzzerButton.disabled = false;
            console.error('Error stopping fuzzer:', error);
        }
    });
}

// SSE 스트림 시작 함수
function startFuzzerSSEStream() {
    if (fuzzerEventSource) {
        fuzzerEventSource.close();
    }
    fuzzerEventSource = new EventSource('/fuzzer/stream');

    fuzzerEventSource.onmessage = (event) => {
        if (event.data === ':heartbeat' || event.data.trim() === '') {
            return;
        }
        try {
            const message = JSON.parse(event.data);
            handleFuzzerSSEMessage(message);
        } catch (e) {
            console.error("Error parsing SSE message:", e, event.data);
        }
    };

    fuzzerEventSource.onerror = (error) => {
        console.error('SSE Error:', error);
        fuzzerStatusMessage.textContent = 'SSE 연결 오류 발생. 퍼징이 중지되었을 수 있습니다.';
        fuzzerStatusMessage.style.color = 'red';
        startFuzzerButton.disabled = false;
        stopFuzzerButton.disabled = true;
        const overallStatus = document.getElementById('fuzzer-overall-status');
        if (overallStatus) {
            overallStatus.textContent = 'Status: Idle';
            overallStatus.style.backgroundColor = '#6c757d';
        }
        if (fuzzerEventSource) {
            fuzzerEventSource.close();
            fuzzerEventSource = null;
        }
    };
}

// SSE 메시지 처리 함수
function handleFuzzerSSEMessage(message) {
    const overallStatus = document.getElementById('fuzzer-overall-status');
    if (message.type === 'status') {
        fuzzerStatusMessage.textContent = message.message;
        fuzzerStatusMessage.style.color = message.status_type === 'error' ? 'red' : (message.status_type === 'success' ? 'green' : 'white');
        if (message.message === 'completed') {
            startFuzzerButton.disabled = false;
            stopFuzzerButton.disabled = true;
            if (overallStatus) {
                overallStatus.textContent = 'Status: Idle';
                overallStatus.style.backgroundColor = '#6c757d';
            }
            if (fuzzerEventSource) {
                fuzzerEventSource.close();
                fuzzerEventSource = null;
            }
        }
    } else if (message.type === 'counts_update') {
        const counts = message.data;
        fuzzerTotalAttemptsSpan.textContent = counts.total;
        fuzzerSuccessfulResponsesSpan.textContent = counts.success;
        fuzzerErrorResponsesSpan.textContent = counts.error;
        fuzzerInterestingResponsesSpan.textContent = counts.interesting;
    } else if (message.type === 'scan_result') {
        // 흥미로운 결과만 테이블에 추가
        const resultData = message.data;
        const row = fuzzerResultsTableBody.insertRow(0); // 최신 결과가 위로 오도록
        row.style.backgroundColor = 'rgba(255, 99, 132, 0.2)'; // 빨간색 계열로 강조

        row.insertCell().textContent = new Date(resultData.timestamp).toLocaleTimeString();
        
        const payloadCell = row.insertCell();
        payloadCell.textContent = resultData.payload.substring(0, 50) + (resultData.payload.length > 50 ? '...' : ''); // 너무 길면 자르기
        payloadCell.title = resultData.payload; // 툴팁으로 전체 페이로드 표시

        row.insertCell().textContent = `${resultData.method} ${resultData.url.substring(0, 70) + (resultData.url.length > 70 ? '...' : '')}`; // URL도 자르기
        row.insertCell().textContent = resultData.status_code;
        row.insertCell().textContent = resultData.response_length;

        const detailCell = row.insertCell();
        const detailButton = document.createElement('button');
        detailButton.textContent = '상세';
        detailButton.className = 'button small';
        detailButton.onclick = () => showFuzzerDetailModal(resultData);
        detailCell.appendChild(detailButton);

    } else if (message.type === 'log') {
        const logEntry = message.data;
        const p = document.createElement('p');
        p.textContent = `[${new Date(logEntry.timestamp).toLocaleTimeString()}] [${logEntry.event_type}] ${JSON.stringify(logEntry.details || logEntry)}`;
        fuzzerLogArea.appendChild(p);
        fuzzerLogArea.scrollTop = fuzzerLogArea.scrollHeight; // 스크롤 하단으로 유지
    }
}