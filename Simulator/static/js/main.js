// static/js/main.js

console.debug("main.js 파일 로드 및 실행 시작");

const DEFAULT_IP_VALUE = '0.0.0.0';
const DEFAULT_PORT_VALUE = '1024';

// --- 추가: 시뮬레이션 상태를 추적하는 변수 ---
let isSimulationRunning = false; 

function openNav() { //Sidebar 열기
    document.getElementById("sidebar").style.width = "12.5rem";
}

function closeNav() { //Sidebar 닫기
    document.getElementById("sidebar").style.width = "0";
}

function generateRandomIp() { //랜덤 IP 생성
    let octets = Array.from({length: 4}, () => Math.floor(Math.random() * 256));
    if (octets.every(n => n === 0) || octets.every(n => n === 255)) {
        return generateRandomIp(); // 0.0.0.0 또는 255.255.255.255 제외
    }
    return octets.join('.');
}

function generateRandomPort() { //랜덤 Port 생성 (Well-Known Port 제외)
    const minPort = 1024;
    const maxPort = 65535;
    return String(Math.floor(Math.random() * (maxPort - minPort + 1)) + minPort);
}

// 페이지 우측 상단 Status 업데이트
function updateStatus(statusText, statusType = 'idle') {
    const statusMessage = document.getElementById('statusMessage'); 

    if (statusMessage) {
        statusMessage.textContent = statusText;
        statusMessage.classList.remove('idle', 'running', 'success', 'error');
        statusMessage.classList.add(statusType);
    }
}

function isValidIp(ip) { //IP 유효성 검사
    const ipv4Regex = /^(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$/;
    return ipv4Regex.test(ip);
}

function isValidPort(port) { //Port 유효성 검사
    const portNum = parseInt(port, 10);
    return !isNaN(portNum) && portNum >= 0 && portNum <= 65535;
}

function handleIpInput(event) { //IP 입력 필드 값 보정
    let value = event.target.value;
    value = value.replace(/[^0-9.]/g, ''); //숫자, 점(.) 외 문자 제거

    const IP = value.split('.'); // IP라는 변수명 유지
    let newIP = [];

    for (let i = 0; i < IP.length; i++) {
        let octet = IP[i]; // 루프 내에서는 'octet'으로 변경하여 상위 'IP' 변수와 충돌 방지

        // 0 제거
        if (octet.length > 1 && octet.startsWith('0')) {
            octet = String(parseInt(octet, 10));
        }

        if (octet === '') { 
            newIP.push(octet);
            continue;
        }

        let num = parseInt(octet, 10);
        if (num > 255) { //255 넘을 경우
            octet = '255';
        }
        newIP.push(octet);
    }
    
    if (newIP.length > 4) { 
        newIP = newIP.slice(0, 4);
    }

    event.target.value = newIP.join('.');
}

function handleIpBlur(event) {
    let value = event.target.value.trim();
    if (value === '') {
        event.target.value = DEFAULT_IP_VALUE;
        return;
    }

    if (value.endsWith('.')) {
        value = value.slice(0, -1); // 마지막에 .으로 끝나면 제거
    }

    const IP = value.split('.'); // IP라는 변수명 유지
    while (IP.length < 4) {
        IP.push('0'); // 4개의 옥텟이 되도록 0으로 채움
    }
    const formattedIP = IP.map(octet => { // formattedIP로 변경, 루프 내에서는 'octet'으로 변경
        if (octet === '') return '0';
        
        // blur 시에도 선행 0 제거 로직 추가
        if (octet.length > 1 && octet.startsWith('0')) {
            octet = String(parseInt(octet, 10));
        }

        let num = parseInt(octet, 10);
        return String(Math.min(255, Math.max(0, num))); // 0-255 범위 유지
    });
    event.target.value = formattedIP.join('.');
}

/**
 * Port 입력 필드의 실시간 값을 보정합니다. (숫자만 허용, 0-65535 범위 제한)
 * @param {Event} event - input 이벤트 객체
 */
function handlePortInput(event) {
    let value = event.target.value;
    value = value.replace(/[^0-9]/g, ''); // 숫자만 허용

    let num = parseInt(value, 10);
    if (isNaN(num)) {
        value = ''; // 숫자가 아니면 빈 문자열
    } else if (num < 0) {
        value = '0';
    } else if (num > 65535) {
        value = '65535';
    }
    event.target.value = value;
}

/**
 * Port 입력 필드에서 포커스를 잃었을 때 빈 값이면 기본값으로 설정합니다.
 * @param {Event} event - blur 이벤트 객체
 */
function handlePortBlur(event) {
    if (event.target.value.trim() === '') {
        event.target.value = DEFAULT_PORT_VALUE;
    }
}

/**
 * IP/Port 입력 필드와 자동 체크박스의 활성화/비활성화 상태를 설정합니다.
 * @param {HTMLInputElement} autoCheckbox - 자동 설정 체크박스 요소
 * @param {HTMLInputElement} ipInput - IP 입력 필드 요소
 * @param {HTMLInputElement} portInput - Port 입력 필드 요소
 * @param {boolean} isDisabled - 활성화/비활성화 여부 (true면 비활성화)
 */
function setIpPortInputsDisabledState(autoCheckbox, ipInput, portInput, isDisabled) {
    if (autoCheckbox) { // autoCheckbox가 존재하는 경우에만 처리
        autoCheckbox.disabled = isDisabled; // 체크박스 자체의 disabled 상태 설정
        if (autoCheckbox.checked) { // '자동'이 체크되어 있으면 IP/Port 필드는 항상 비활성화
            if (ipInput) ipInput.disabled = true;
            if (portInput) portInput.disabled = true;
        } else { // '자동'이 체크되어 있지 않으면 전달받은 isDisabled 값에 따름
            if (ipInput) ipInput.disabled = isDisabled;
            if (portInput) portInput.disabled = isDisabled;
        }
    } else { // autoCheckbox가 없는 경우 (수동 모드 가정)
        if (ipInput) ipInput.disabled = isDisabled;
        if (portInput) portInput.disabled = isDisabled;
    }
}


/**
 * 시작 및 중지 버튼의 활성화/비활성화 상태를 설정합니다.
 * @param {HTMLButtonElement} startButton - 시작 버튼 요소
 * @param {HTMLButtonElement} stopButton - 중지 버튼 요소
 * @param {boolean} isRunning - 시뮬레이션 실행 중 여부
 */
function setButtonsState(startButton, stopButton, isRunning) {
    if (startButton) startButton.disabled = isRunning;
    if (stopButton) stopButton.disabled = !isRunning;
}

document.addEventListener('DOMContentLoaded', () => {
    const moduleDisplayArea = document.getElementById('mainContent').querySelector('.main__module-container');
    const sidebarLinks = document.querySelectorAll('.sidebar a[data-module]');

    const autoCheckbox = document.getElementById('auto');
    const ipInput = document.getElementById('inputIP');
    const portInput = document.getElementById('inputPort');
    const targetInput = document.getElementById('targetInput');
    const startButton = document.querySelector('.bottom-bar__button-start');
    const stopButton = document.querySelector('.bottom-bar__button-stop');

    // --- IP/Port 입력 필드 이벤트 리스너 연결 ---
    if (ipInput) {
        ipInput.addEventListener('input', handleIpInput);
        ipInput.addEventListener('blur', handleIpBlur);
    }
    if (portInput) {
        portInput.addEventListener('input', handlePortInput);
        portInput.addEventListener('blur', handlePortBlur);
    }

    // --- 초기 모듈 로드 ---
    const initialActiveLink = document.querySelector('.sidebar a.active');
    if (initialActiveLink) {
        loadModule(initialActiveLink.dataset.module);
    } else {
        const reconnaissanceLink = document.querySelector('.sidebar a[data-module="reconnaissance"]');
        if (reconnaissanceLink) {
            reconnaissanceLink.classList.add('active');
            loadModule('reconnaissance');
        }
    }

    // --- 사이드바 링크 클릭 이벤트 처리 ---
    sidebarLinks.forEach(link => {
        link.addEventListener('click', async (event) => {
            // --- 수정: 시뮬레이션 실행 중이면 클릭 방지 ---
            if (isSimulationRunning) {
                event.preventDefault(); // 기본 링크 이동 방지
                console.warn("시뮬레이션이 실행 중이므로 사이드바 메뉴를 변경할 수 없습니다.");
                return; // 함수 종료
            }
            // --- 수정 끝 ---

            event.preventDefault();
            sidebarLinks.forEach(l => l.classList.remove('active'));
            event.target.classList.add('active');
            const moduleName = event.target.dataset.module;
            await loadModule(moduleName);
            closeNav();
        });
    });

    // --- 모듈 로드 함수 ---
    async function loadModule(moduleName) {
        try {
            updateStatus('LOADING...', 'running');
            const response = await fetch(`/module/${moduleName}`);
            if (!response.ok) {
                throw new Error(`HTTP error! status: ${response.status}`);
            }
            const html = await response.text();
            moduleDisplayArea.innerHTML = html;
            moduleDisplayArea.classList.add('module-loaded'); 
            const scripts = moduleDisplayArea.querySelectorAll('script');
            scripts.forEach(oldScript => {
                const newScript = document.createElement('script');
                Array.from(oldScript.attributes).forEach(attr => {
                    newScript.setAttribute(attr.name, attr.value);
                });
                if (oldScript.textContent) {
                    newScript.textContent = oldScript.textContent;
                }
                // 기존 스크립트 노드를 제거하고 새 스크립트 노드를 추가하여 실행 보장
                if (oldScript.parentNode) {
                    oldScript.parentNode.removeChild(oldScript);
                }
                moduleDisplayArea.appendChild(newScript);
            });
            console.debug(`모듈 '${moduleName}' 로드 및 스크립트 실행 완료.`);
            updateStatus('IDLE', 'idle');
        } catch (error) {
            console.error(`모듈 '${moduleName}' 로드 실패:`, error);
            moduleDisplayArea.innerHTML = `<p style="color: red;">모듈 '${moduleName}'을(를) 로드하는 데 실패했습니다: ${error.message}</p>`;
            moduleDisplayArea.classList.remove('module-loaded'); 
            updateStatus('ERROR', 'error');
        }
    }

    // --- IP & Port "자동" 설정 로직 ---
    if (autoCheckbox && ipInput && portInput) {
        // '자동' 체크박스 변경 시 이벤트
        autoCheckbox.addEventListener('change', () => {
            if (autoCheckbox.checked) {
                ipInput.disabled = true;
                portInput.disabled = true;
                ipInput.value = DEFAULT_IP_VALUE;
                portInput.value = DEFAULT_PORT_VALUE;
            } else {
                ipInput.value = DEFAULT_IP_VALUE;
                portInput.value = DEFAULT_PORT_VALUE;
                ipInput.disabled = false;
                portInput.disabled = false;
            }
        });
        
        // 페이지 로드 시 '자동' 체크박스의 초기 상태에 따라 IP/Port 입력 필드 비활성화
        setIpPortInputsDisabledState(autoCheckbox, ipInput, portInput, false); // 초기 상태는 비활성화 아님
    }

    // --- 실행 버튼 관련 로직 ---
    if (startButton) {
        startButton.addEventListener('click', () => {
            console.debug("실행 버튼 클릭!");
            
            let currentIp = ipInput.value;
            let currentPort = portInput.value;

            // '자동' 체크박스가 선택된 경우 IP/Port 자동 생성 및 반영
            if (autoCheckbox && autoCheckbox.checked) {
                currentIp = generateRandomIp();
                currentPort = generateRandomPort();
                ipInput.value = currentIp; // UI 반영
                portInput.value = currentPort; // UI 반영
                console.debug(`새로운 자동 IP 할당됨: ${currentIp}, Port: ${currentPort}`);
            }

            // 유효성 검사
            if (!isValidIp(currentIp)) {
                console.warn("입력 오류: 유효한 IP 주소 (예: 192.168.1.1)를 입력해주세요.");
                updateStatus('ERROR: Invalid IP', 'error');
                return;
            }
            if (!isValidPort(currentPort)) {
                console.warn("입력 오류: 유효한 Port 번호 (0부터 65535 사이의 숫자)를 입력해주세요.");
                updateStatus('ERROR: Invalid Port', 'error');
                return;
            }

            // 유효성 검사 통과 후 실행 로직 시작
            updateStatus('RUNNING', 'running');
            setButtonsState(startButton, stopButton, true); // 시작 버튼 비활성화, 중지 버튼 활성화
            
            // --- 추가: 시뮬레이션 실행 상태 설정 및 사이드바 비활성화 ---
            isSimulationRunning = true; // 시뮬레이션 실행 중으로 상태 변경
            document.getElementById('sidebar').classList.add('sidebar-disabled'); // 사이드바에 disabled 클래스 추가
            // --- 추가 끝 ---

            // 입력 필드 비활성화
            setIpPortInputsDisabledState(autoCheckbox, ipInput, portInput, true); // 실행 중일 때 모든 관련 입력 필드 비활성화
            if (targetInput) targetInput.disabled = true; 
            
            // 여기에 실제 시뮬레이션 시작 로직 (예: fetch API 호출) 추가
            // 예시: setTimeout으로 3초 후 완료 처리
            // setTimeout(() => {
            //     updateStatus('COMPLETED', 'success');
            //     setButtonsState(startButton, stopButton, false); // 버튼 상태 초기화
            //     setIpPortInputsDisabledState(autoCheckbox, ipInput, portInput, false); // IP/Port 입력 필드 활성화
            //     if (targetInput) targetInput.disabled = false;
            //     isSimulationRunning = false; // 시뮬레이션 종료 상태로 변경
            //     document.getElementById('sidebar').classList.remove('sidebar-disabled'); // 사이드바 disabled 클래스 제거
            // }, 3000);
        });
    }

    // --- 중지 버튼 관련 로직 ---
    if (stopButton) {
        stopButton.addEventListener('click', () => {
            console.debug("중지 버튼 클릭!");
            // 시뮬레이션 중지 로직 (백엔드 요청 등)
            updateStatus('IDLE', 'idle');
            setButtonsState(startButton, stopButton, false); // 시작 버튼 활성화, 중지 버튼 비활성화
            setIpPortInputsDisabledState(autoCheckbox, ipInput, portInput, false); // IP/Port 입력 필드 활성화
            if (targetInput) targetInput.disabled = false; // 타겟 입력 필드 활성화
            
            // --- 추가: 시뮬레이션 종료 상태 설정 및 사이드바 활성화 ---
            isSimulationRunning = false; // 시뮬레이션 종료 상태로 변경
            document.getElementById('sidebar').classList.remove('sidebar-disabled'); // 사이드바 disabled 클래스 제거
        });
    }
    
    // --- 초기 버튼 및 필드 상태 설정 ---
    setButtonsState(startButton, stopButton, false); // 시작 버튼 활성화, 중지 버튼 비활성화
    if (targetInput) targetInput.disabled = false;
}); // DOMContentLoaded 이벤트 리스너 끝