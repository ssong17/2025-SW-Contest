// static/js/utils.js

export const DEFAULT_IP = '0.0.0.0';
export const DEFAULT_PORT = '1024';

let isRun = false;
let sse = null;

let startButton, stopButton, autoCheckbox, ipInput, portInput,
 targetInput, sidebarLink, statusMessage, log, hamburgerMenu;

export function initUtils(elements) {
    ({
        startButton, stopButton, autoCheckbox, ipInput, portInput, targetInput,
        sidebarLink, statusMessage, log, hamburgerMenu
    } = elements);

    connectSSE();
}

export function openNav() { //Sidebar 열기
    document.getElementById("sidebar").style.width = "12.5rem";
}

export function closeNav() { //Sidebar 닫기
    document.getElementById("sidebar").style.width = "0rem";
}

// 페이지 우측 상단 Status 업데이트
export function updateStatus(statusText, statusType = 'green') {
    if (statusMessage) {
        statusMessage.textContent = statusText;
        statusMessage.className = '';
        statusMessage.classList.add(statusType);
    }
}

//UI 요소 상태 제어
export function setUIState(runState) {
    isRun = runState;
    const hasActiveModule = document.querySelector('.sidebar a.active') !== null;

    //시작, 중지 버튼, checkbox, target 활성화 여부 결정
    if (startButton) startButton.disabled = isRun || !hasActiveModule;
    if (stopButton) stopButton.disabled = !isRun;
    if (autoCheckbox) autoCheckbox.disabled = isRun;
    if (targetInput) targetInput.disabled = isRun; 

    //IP, Port 입력 상태 결정
    const inputDisable = (autoCheckbox && autoCheckbox.checked) || isRun; 
    if (ipInput) ipInput.disabled = inputDisable; 
    if (portInput) portInput.disabled = inputDisable;

    //햄버거 메뉴 및 사이드바 상태 제어
    if (hamburgerMenu) {
        hamburgerMenu.classList.toggle('disabled', isRun); //비활성화 스타일 적용
        hamburgerMenu.style.pointerEvents = isRun ? 'none' : ''; //마우스 이벤트 반응 결정
        hamburgerMenu.style.cursor = isRun ? 'not-allowed' : ''; //마우스 커서 변경
    }

    //햄버거 메뉴 열려있으면 자동 닫기
    if (isRun) {
        closeNav();
    }
    
    //run 상태에 따라 sidebar 클릭 여부 조절
    if (sidebarLink) {
        sidebarLink.forEach(link => {
            link.classList.toggle('disabled', isRun);
            link.style.pointerEvents = isRun ? 'none' : '';
        });
    }

    //모듈 세부 설정 입력 필드 비활성화
    const moduleContainer = document.getElementById('mainContent').querySelector('.main__module-container');
    if (moduleContainer) {
        const moduleInputs = moduleContainer.querySelectorAll('input, select, button, a');
        moduleInputs.forEach(input => {
            input.disabled = isRun;
        });
    }
}

export function normalizeIP(IP, isBlur = false) { //IP 보정
    const newIP = [];

    for (let i = 0; i < IP.length; i++) {
        let octet = IP[i];

        if (octet === '') { //4자리 유지 (빈 공간 유지)
            newIP.push('');
            continue;
        }

        if (octet.length > 1 && octet.startsWith('0')) { //한 자리 이상 0 입력
            octet = String (parseInt(octet, 10)); //0 제거
        }

        let num = parseInt(octet, 10);
        if (isNaN(num)) num = 0;

        octet = String(Math.min(255, Math.max(0, num))); //0~255 범위 확인

        newIP.push(octet);
    }

    if (isBlur) {
        while (newIP.length < 4) { //4자리 미만인 경우
            newIP.push('0');
        }
    }

    return newIP.slice(0, 4);
}

export function handleIpInput(event) { //IP 실시간 입력 보정
    let value = event.target.value.replace(/[^0-9.]/g, ''); //숫자, . 외 문자 제거

    const IP = value.split('.');
    const newIP = normalizeIP(IP);
   
    event.target.value = newIP.join('.'); //IP 값 반환
}

export function handleIpBlur(event) { //IP 입력 후 보정 (Blur 경우)
    let value = event.target.value.trim();

    if (value === '') { //아무것도 입력하지 않은 경우
        event.target.value = DEFAULT_IP;
        return;
    }

    if (value.endsWith('.')) { //마지막에 .으로 끝난 경우
        value = value.slice(0, -1);
    }

    const IP = value.split('.'); // . 을 기준으로 배열 생성
    const newIP = normalizeIP(IP, true);

    event.target.value = newIP.join('.'); //IP 값 반환
}

export function isValidIp(ip) { //IP 형식 유효성 검사
    const IPv4 = /^(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$/;
    return IPv4.test(ip);
}

export function generateRandomIp() { //랜덤 IP 생성
    let octets = Array.from({length: 4}, () => Math.floor(Math.random() * 256));
    if (octets.every(n => n === 0) || octets.every(n => n === 255)) {
        return generateRandomIp(); // 0.0.0.0 또는 255.255.255.255 제외
    }
    return octets.join('.');
}

export function isValidPort(port) { //Port 유효성 검사
    const portNum = parseInt(port, 10);

    return !isNaN(portNum) && portNum >= 0 && portNum <= 65535;
}

export function handlePortInput(event) { //Prot 실시간 입력 보정
    let port = event.target.value.replace(/[^0-9]/g, ''); //숫자만 허용
    let num = parseInt(port, 10);

    if (isNaN(num)) { //숫자가 아닐 경우
        port = '';
    } else if (num < 0) { //0보다 작을 경우
        port = '0'; 
    } else if (num > 65535) { //65535 보다 클 경우
        port = '65535';
    } else if (port.length > 1 && port.startsWith('0')) { //한 자리 이상 0 입력
        port = String(parseInt(port, 10)); //0 제거
    }
    
    event.target.value = port;
}

export function handlePortBlur(event) { //Port 입력 후 보정 (Blur 경우)
    if (event.target.value.trim() === '') {
        event.target.value = DEFAULT_PORT;
    }
}

export function generateRandomPort() { //랜덤 Port 생성 (Well-Known Port 제외)
    const minPort = 1024;
    const maxPort = 65535;
    return String(Math.floor(Math.random() * (maxPort - minPort + 1)) + minPort);
}

//main 입력 필드에서 값 가져오기
export function getAttackParams() {
    const autoChecked = autoCheckbox ? autoCheckbox.checked : false;
    
    if (autoChecked) {
        if (ipInput) ipInput.value = generateRandomIp();
        if (portInput) portInput.value = generateRandomPort();
    }
    
    return {
        target: targetInput ? targetInput.value : '',
        ip: ipInput ? ipInput.value : '',
        port: portInput ? portInput.value : '',
    };
}

export function connectSSE() {
    if (sse) {
        sse.close();
    }

    sse = new EventSource('/sse');
    
    sse.onmessage = function(event) {
        try {
            const data = JSON.parse(event.data);
            log.textContent += JSON.stringify(data, null, 2) + '\n';
        } catch (e) {
            log.textContent += event.data + '\n';
        }
        log.scrollTop = log.scrollHeight;
    };
    
    // 이벤트 타입별 핸들러
    sse.addEventListener('attack_start', function(event) {
        const data = JSON.parse(event.data);
        log.textContent += `\n[${data.attack_name}] 공격 시작 (ID: ${data.attack_id})\n`;
        
        updateStatus('RUNNING', 'orange');
        setUIState(true);
    });

    sse.addEventListener('attack_complete', function(event) {
        const data = JSON.parse(event.data);
        log.textContent += `[${data.attack_name}] 공격 완료!\n`;
        
        updateStatus('IDLE', 'green');
        setUIState(false);
    });
    
    sse.addEventListener('attack_error', function(event) {
        const data = JSON.parse(event.data);
        log.textContent += `[ERROR] [${data.attack_name}] 오류 발생: ${data.message}\n`;
        
        updateStatus('ERROR', 'red');
        setUIState(false);
    });

    sse.onerror = function(error) {
        console.error('SSE connection failed:', error);
        log.textContent += '[ERROR] SSE connection failed.\n';
        sse.close();

        updateStatus('ERROR', 'red');
        setUIState(false);
    };
}

//공격 시작
export async function startAttack(moduleConfig) {
    if (isRun) {
        console.warn("이미 공격이 실행 중입니다.");
        return;
    }

    const { target, ip, port } = getAttackParams();
    
    if (!isValidIp(target) || !isValidIp(ip) || !isValidPort(port)) {
        console.warn("유효한 IP/Port 값을 입력해주세요.");
        updateStatus('ERROR', 'red');
        return;
    }

    const requestBody = {
        attack_name: moduleConfig.attack_name,
        target_url: target,
        attacker_ip: ip,
        attacker_port: port,
        ...moduleConfig,
    };
    
    try {
        const response = await fetch('/${moduleConfig.attack_name}/start', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(requestBody)
        });
        const result = await response.json();
        if (!result.success) {
            console.error('공격 시작 요청 실패:', result.message);
            updateStatus('ERROR', 'red');
            setUIState(false); // 실패 시 상태 초기화
        } else {
            console.log('공격 시작 요청 성공:', result.message);
        }
    } catch (error) {
        console.error('Module 호출 중 오류 발생:', error);
        updateStatus('ERROR', 'red');
        setUIState(false); // 실패 시 상태 초기화
    }
}

//공격 중지
export async function stopAttack() {
    if (!isRun) {
        console.warn("실행 중인 공격이 없습니다.");
        return;
    }
    
    try {
        const activeModule = document.querySelector('.sidebar a.active').dataset.moduleName;
        const url = `/${activeModule}/stop`;

        const response = await fetch(url, { method: 'POST' });
        const result = await response.json();
        if (result.success) {
            console.log('공격 정지 요청 성공:', result.message);
        } else {
            console.error('공격 정지 요청 실패:', result.message);
            updateStatus('ERROR', 'red');
        }
    } catch (error) {
        console.error('Module 호출 중 오류 발생:', error);
        updateStatus('ERROR', 'red');
    }
}