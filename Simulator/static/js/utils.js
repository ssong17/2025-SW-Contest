// static/js/utils.js
import { closeNav } from "./main.js";

export const DEFAULT_IP = '0.0.0.0';
export let isRun = false;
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

// 페이지 우측 상단 Status 업데이트
export function updateStatus(statusText, statusType = 'green') {
    if (statusMessage) {
        statusMessage.textContent = statusText;
        statusMessage.className = '';
        statusMessage.classList.add(statusType);
    }
}

// UI 요소 상태 제어
export function setUIState(runState, startState = false) {
    isRun = runState;

    // 실행 버튼 상태 제어
    if (startButton) {
        startButton.disabled = startState;
    }
    
    // 중지 버튼 상태 제어
    if (stopButton) {
        stopButton.disabled = !runState;
    }

    if (autoCheckbox) autoCheckbox.disabled = runState;
    const inputDisabled = runState || (autoCheckbox && autoCheckbox.checked);

    if (ipInput) ipInput.disabled = inputDisabled; 
    if (portInput) portInput.disabled = inputDisabled;
    if (targetInput) targetInput.disabled = runState;

    // 햄버거 메뉴 및 사이드바 상태 제어
    if (hamburgerMenu) {
        hamburgerMenu.classList.toggle('disabled', runState);
        hamburgerMenu.style.pointerEvents = runState ? 'none' : '';
        hamburgerMenu.style.cursor = runState ? 'not-allowed' : '';
    }
    
    // run 상태에 따라 sidebar 클릭 여부 조절
    if (sidebarLink) {
        sidebarLink.forEach(link => {
            link.classList.toggle('disabled', runState);
            link.style.pointerEvents = runState ? 'none' : '';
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

export function generateRandomPort() { //랜덤 Port 생성 (Well-Known Port 제외)
    const minPort = 1024;
    const maxPort = 65535;
    return String(Math.floor(Math.random() * (maxPort - minPort + 1)) + minPort);
}

//min, max 값에 따라서 숫자 값 자동 보정
export function normalizeValue(input, defaultValue) {
    let value = input.value.replace(/[^0-9]/g, '') //숫자 외 문자 제거
    let num = parseInt(value, 10);
    
    const min = input.min ? parseInt(input.min, 10): -Infinity;
    const max = input.max ? parseInt(input.max, 10) : -Infinity;

    if (isNaN(num) || value.trim() === '') {
        input.value = defaultValue;
    } else {
        if (num < min) {
            num = min;
        } else if (num > max) {
            num = max;
        } input.value = String(num);
    }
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
            if (log) {
                log.textContent += JSON.stringify(data, null, 2) + '\n';
                log.scrollTop = log.scrollHeight;
            }
        } catch (e) {
            if (log) {
                log.textContent += event.data + '\n';
            }
        }
    };
    
    // 이벤트 타입별 핸들러
    sse.addEventListener('attack_start', function(event) {
        const data = JSON.parse(event.data);
        if (log) log.textContent += `\n[${data.attack_name}] 공격 시작 (ID: ${data.attack_id})\n`;
        
        updateStatus('RUNNING', 'orange');
        setUIState(true, true);
    });

    sse.addEventListener('attack_complete', function(event) {
        const data = JSON.parse(event.data);
        log.textContent += `[${data.attack_name}] 공격 완료!\n`;
        
        updateStatus('IDLE', 'green');
        setUIState(false);
    });
    
    sse.addEventListener('attack_error', function(event) {
        const data = JSON.parse(event.data);
        if (log) log.textContent += `[ERROR] [${data.attack_name}] 오류 발생: ${data.message}\n`;
        
        updateStatus('ERROR', 'red');
        setUIState(false);
    });

    sse.onerror = function(error) {
        console.error('SSE connection failed:', error);
        if (log) log.textContent += '[ERROR] SSE connection failed.\n';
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

    closeNav();

    const { target, ip, port } = getAttackParams();

    const requestBody = {
        attack_name: moduleConfig.attack_name,
        target_url: target,
        attacker_ip: ip,
        attacker_port: port,
        ...moduleConfig,
    };
    
    try {
        const response = await fetch(`/${moduleConfig.attack_name}/start`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(requestBody)
        });

        const result = await response.json();
        console.log('서버 응답:', result);

        if (result.status !== 'success') {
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
    setUIState(false);
    updateStatus('STOP', 'yellow');
    
    try {
        const activeModule = document.querySelector('.sidebar a.active').dataset.module;

        if (!activeModule) {
            console.error("실행 중인 모듈을 찾을 수 없습니다");
            updateStatus('ERROR', 'red');
            return;
        }
        const url = `/${activeModule}/stop`;

        const response = await fetch(url, { method: 'POST' });
        const result = await response.json();
        if (result.success) {
            console.log('공격 중지 요청 성공:', result.message);
        } else {
            console.error('공격 중지 요청 실패:', result.message);
            updateStatus('ERROR', 'red');
        }
    } catch (error) {
        console.error('공격 중지 요청 호출 중 오류 발생:', error);
        updateStatus('ERROR', 'red');
    }
}