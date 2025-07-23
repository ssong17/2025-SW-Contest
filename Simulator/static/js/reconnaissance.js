// Simulator/static/js/reconnaissance.js

document.addEventListener('DOMContentLoaded', () => {
    const targetUrlInput = document.getElementById('targetUrl');
    const startButton = document.getElementById('startButton');
    const stopButton = document.getElementById('stopButton');
    const reconOutput = document.getElementById('recon-output');

    let eventSource = null; // SSE 연결을 위한 EventSource 객체
    let isReconRunning = false; // 정찰 실행 상태 플래그

    // 초기 상태 확인 함수
    async function checkReconStatus() {
        try {
            const response = await fetch('/reconnaissance/status');
            const data = await response.json();
            if (data.status === 'running') {
                isReconRunning = true;
                startButton.disabled = true;
                stopButton.disabled = false;
                appendLogMessage('info', '이전 정찰이 실행 중인 것으로 감지되었습니다. 로그 스트림을 다시 연결합니다.');
                startLogStream(); // 실행 중이면 스트림 재시작
            } else {
                isReconRunning = false;
                startButton.disabled = false;
                stopButton.disabled = true;
                appendLogMessage('info', '정찰 준비 완료. 대상 URL을 입력하고 "정찰 시작"을 클릭하세요.');
            }
        } catch (error) {
            console.error('Failed to get reconnaissance status:', error);
            appendLogMessage('error', '정찰 상태를 불러오는 데 실패했습니다.');
        }
    }

    // 로그 메시지를 UI에 추가하는 함수
    function appendLogMessage(level, message) {
        const logEntry = document.createElement('div');
        logEntry.classList.add('log-entry');
        
        // 로그 레벨에 따른 클래스 추가 (CSS 스타일링을 위해)
        switch (level.toLowerCase()) {
            case 'info':
                logEntry.classList.add('log-info');
                break;
            case 'warning':
                logEntry.classList.add('log-warning');
                break;
            case 'error':
                logEntry.classList.add('log-error');
                break;
            case 'debug':
                logEntry.classList.add('log-debug');
                break;
            case 'complete': // 완료 이벤트 처리
                logEntry.classList.add('log-complete');
                message = `--- 정찰 완료: ${JSON.stringify(message, null, 2)} ---`; // 최종 결과는 예쁘게 포맷
                break;
            case 'found': // 'Found' 상태 (예: Gobuster에서 경로 발견)
                logEntry.classList.add('log-found');
                break;
            default:
                break;
        }
        
        logEntry.textContent = message; // 텍스트 내용 설정
        reconOutput.appendChild(logEntry); // 로그 영역에 추가
        reconOutput.scrollTop = reconOutput.scrollHeight; // 스크롤을 항상 아래로 이동
    }

    // SSE 로그 스트림 시작 함수
    function startLogStream() {
        // 기존 EventSource 연결이 있다면 닫고 새로 시작
        if (eventSource) {
            eventSource.close();
        }

        reconOutput.innerHTML = ''; // 새 스트림 시작 시 로그 영역 초기화
        appendLogMessage('info', '로그 스트림 연결 중...');

        eventSource = new EventSource('/reconnaissance/stream');

        // 'log' 이벤트 리스너 (기본 로그 메시지)
        eventSource.addEventListener('message', (event) => {
            try {
                const data = JSON.parse(event.data);
                // SSE 'message' 이벤트의 기본 data는 'event: message'로 오지 않습니다.
                // 따라서, 서버에서 `event: log`를 명시적으로 보내지 않으면 기본 'message'로 들어옵니다.
                // 여기서는 서버에서 `event: <type>`을 명시적으로 보낸다고 가정하고 처리합니다.
                // 만약 서버에서 `event: message`로만 보낸다면, `data` 자체가 로그 엔트리가 됩니다.
                appendLogMessage(data.level || 'info', data.message || JSON.stringify(data));
            } catch (e) {
                console.error('Error parsing SSE message:', e, event.data);
                appendLogMessage('error', `로그 파싱 오류: ${event.data}`);
            }
        });

        // 사용자 정의 이벤트 리스너: 'log' (모듈 내에서 명시적으로 `event: log`로 보낸 경우)
        eventSource.addEventListener('log', (event) => {
            try {
                const data = JSON.parse(event.data);
                appendLogMessage(data.level, data.message);
            } catch (e) {
                console.error('Error parsing SSE log event:', e, event.data);
                appendLogMessage('error', `로그 파싱 오류 (log 이벤트): ${event.data}`);
            }
        });

        // 사용자 정의 이벤트 리스너: 'complete' (정찰 완료 시)
        eventSource.addEventListener('complete', (event) => {
            try {
                const results = JSON.parse(event.data);
                appendLogMessage('complete', results); // 최종 결과 메시지 출력
                eventSource.close(); // 스캔 완료 후 SSE 연결 종료
                isReconRunning = false;
                startButton.disabled = false;
                stopButton.disabled = true;
                appendLogMessage('info', '정찰 시뮬레이션이 성공적으로 완료되었습니다.');
            } catch (e) {
                console.error('Error parsing SSE complete event:', e, event.data);
                appendLogMessage('error', `완료 메시지 파싱 오류: ${event.data}`);
            }
        });

        // 사용자 정의 이벤트 리스너: 'error' (정찰 중 오류 발생 시)
        eventSource.addEventListener('error', (event) => {
            try {
                const errorData = JSON.parse(event.data);
                appendLogMessage('error', `시뮬레이션 오류: ${errorData.message || '알 수 없는 오류'}`);
            } catch (e) {
                console.error('Error parsing SSE error event:', e, event.data);
                appendLogMessage('error', `오류 메시지 파싱 오류: ${event.data}`);
            }
            // 오류 발생 시에도 연결 종료 (필요에 따라 재연결 로직 추가 가능)
            eventSource.close();
            isReconRunning = false;
            startButton.disabled = false;
            stopButton.disabled = true;
        });

        // EventSource 연결이 열렸을 때
        eventSource.onopen = () => {
            console.log('SSE 연결이 열렸습니다.');
            appendLogMessage('info', '실시간 로그 스트림 연결됨.');
        };

        // EventSource 연결이 닫혔을 때
        eventSource.onclose = () => {
            console.log('SSE 연결이 닫혔습니다.');
            if (!isReconRunning) { // 정찰이 실행 중이 아닐 때만 "연결 해제됨" 메시지 표시
                appendLogMessage('info', '실시간 로그 스트림 연결 해제됨.');
            }
        };
    }

    // "정찰 시작" 버튼 클릭 이벤트 핸들러
    startButton.addEventListener('click', async () => {
        const targetUrl = targetUrlInput.value.trim();
        if (!targetUrl) {
            alert('대상 URL을 입력해주세요.');
            return;
        }

        startButton.disabled = true;
        stopButton.disabled = false;
        isReconRunning = true;
        reconOutput.innerHTML = ''; // 새 시작 시 로그 초기화
        appendLogMessage('info', `정찰 시작 요청: ${targetUrl}`);

        try {
            const response = await fetch('/reconnaissance/start', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                },
                body: JSON.stringify({ target_url: targetUrl }),
            });
            const data = await response.json();
            appendLogMessage(data.status, data.message);

            if (data.status === 'success') {
                startLogStream(); // 성공적으로 시작되면 로그 스트림 시작
            } else {
                // 시작 실패 시 버튼 상태 원상 복구
                isReconRunning = false;
                startButton.disabled = false;
                stopButton.disabled = true;
            }
        } catch (error) {
            console.error('정찰 시작 요청 실패:', error);
            appendLogMessage('error', `정찰 시작 중 오류 발생: ${error.message}`);
            // 오류 발생 시 버튼 상태 원상 복구
            isReconRunning = false;
            startButton.disabled = false;
            stopButton.disabled = true;
        }
    });

    // "정찰 중지" 버튼 클릭 이벤트 핸들러
    stopButton.addEventListener('click', async () => {
        if (!isReconRunning) {
            appendLogMessage('info', '실행 중인 정찰이 없습니다.');
            return;
        }

        stopButton.disabled = true;
        appendLogMessage('info', '정찰 중지 요청 중...');

        try {
            const response = await fetch('/reconnaissance/stop', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                },
            });
            const data = await response.json();
            appendLogMessage(data.status, data.message);

            // 중지 요청 성공 여부와 관계없이 UI 상태 업데이트
            isReconRunning = false;
            startButton.disabled = false;
            stopButton.disabled = true;
            if (eventSource) {
                eventSource.close(); // SSE 연결 종료
            }
        } catch (error) {
            console.error('정찰 중지 요청 실패:', error);
            appendLogMessage('error', `정찰 중지 중 오류 발생: ${error.message}`);
            // 오류 발생 시, 사용자가 다시 시도할 수 있도록 stop 버튼을 활성화할 수도 있습니다.
            stopButton.disabled = false; 
        }
    });

    // 페이지 로드 시 초기 상태 확인
    checkReconStatus();
});