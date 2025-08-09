// static/js/utils.js

import { closeNav } from "./main.js";

// 전역 상수 및 변수 선언
export const DEFAULT_IP = '127.0.0.1'; // 기본 IP 주소
export const DEFAULT_PORT = '1024'; // 기본 포트 번호
export let isRun = false; // 시뮬레이션 실행 상태 (기본값: false)
let sse = null; // Server-Sent Events 연결 객체

// DOM 요소를 저장할 변수 목록
let startButton, stopButton, autoCheckbox, ipInput, portInput,
    targetInput, sidebarLink, statusMessage, logArea, hamburgerMenu;

/**
 * 전역 변수들을 초기화 및 SSE 연결 시작
 * @param {object} elements : 필요한 DOM 요소들을 담고 있는 객체
 */
export function initUtils(elements) {
    ({
        startButton, stopButton, autoCheckbox, ipInput, portInput, targetInput,
        sidebarLink, statusMessage, logArea, hamburgerMenu
    } = elements);

    connectSSE();
}

/**
 * 페이지 우측 상단의 상태 메시지를 업데이트
 * @param {string} statusText : 표시할 상태 텍스트
 * @param {string} statusType : 상태에 해당하는 CSS 클래스 ('green', 'orange', 'red')
 */
export function updateStatus(statusText, statusType = 'green') {
    if (statusMessage) {
        statusMessage.textContent = statusText;
        statusMessage.className = '';
        statusMessage.classList.add(statusType);
    }
}

/**
 * UI 요소들의 활성/비활성 상태를 제어
 * @param {boolean} runState : 시뮬레이션 실행 상태 (true: 실행, false: 중지)
 **/
export function setUIState(runState) {
    isRun = runState;
    // 시작 버튼 로직  (targetInput과 모듈 선택으로 활성화 여부 결정)
    const isTargetEmpty = !targetInput || targetInput.value.trim() === '';
    let isModuleSelected = false;

    // 현재 모듈에 대한 설정값을 가져오는 함수가 존재할 경우
    if (window.getModuleConfig && typeof window.getModuleConfig === 'function') {
        const moduleConfig = window.getModuleConfig();
        if (window.currentModule === 'manual' && moduleConfig.command) {
            isModuleSelected = moduleConfig.command.trim() !== '';
        } else if (window.currentModule !== 'manual') {
            isModuleSelected = moduleConfig.types && moduleConfig.types.length > 0;
        }
    }

    if (startButton) {
        startButton.disabled = runState || isTargetEmpty || !isModuleSelected;
    } if (stopButton) {
        stopButton.disabled = !runState;
    }

    // IP, Port, Auto 체크박스 상태 제어
    const inputDisabled = runState || (autoCheckbox && autoCheckbox.checked);
    if (autoCheckbox) autoCheckbox.disabled = runState;
    if (ipInput) ipInput.disabled = inputDisabled;
    if (portInput) portInput.disabled = inputDisabled;
    if (targetInput) targetInput.disabled = runState;

    // 햄버거 메뉴, 사이드바 링크 상태 제어
    if (hamburgerMenu) {
        hamburgerMenu.classList.toggle('disabled', runState);
        hamburgerMenu.style.pointerEvents = runState ? 'none' : '';
        hamburgerMenu.style.cursor = runState ? 'not-allowed' : '';
    } if (sidebarLink) {
        sidebarLink.forEach(link => {
            link.classList.toggle('disabled', runState);
            link.style.pointerEvents = runState ? 'none' : '';
        });
    }

    // // 현재 로드된 모듈의 UI 상태 업데이트 함수를 동적으로 호출
    // if (window.currentModule) {
    //     const updateFuncName = `update${window.currentModule.charAt(0).toUpperCase() + window.currentModule.slice(1)}ModuleUIState`;
    //     if (window[updateFuncName] && typeof window[updateFuncName] === 'function') {
    //         window[updateFuncName]();
    //     }
    // }
}

/**
 * IP 주소의 옥텟 값을 정규화
 * @param {string[]} IP : '.'으로 분리된 IP 옥텟 문자열 배열
 * @param {boolean} isBlur : blur 이벤트 발생 여부
 * @returns {string[]} : 정규화된 옥텟 문자열 배열
 */
export function normalizeIP(IP, isBlur = false) {
    const newIP = [];

    for (let i = 0; i < IP.length; i++) {
        let octet = IP[i];

        if (octet === '') {
            newIP.push('');
            continue;
        }

        // 0으로 시작하는 숫자 0 제거
        if (octet.length > 1 && octet.startsWith('0')) {
            octet = String(parseInt(octet, 10));
        }

        let num = parseInt(octet, 10);
        if (isNaN(num)) num = 0;

        // 옥텟 값 제한
        octet = String(Math.min(255, Math.max(0, num)));
        newIP.push(octet);
    }

    // blur 이벤트 시 IP 주소를 4개의 옥텟으로 채움 (Ex: '127.' -> '127.0.0.0')
    if (isBlur) {
        while (newIP.length < 4) {
            newIP.push('0');
        }
    }

    return newIP.slice(0, 4);
}

/**
 * IP 입력 필드에 입력 이벤트 발생 시 호출
 * @param {Event} event : input 이벤트 객체
 */
export function handleIpInput(event) {
    // 숫자 + '.'만 남기고 모두 제거
    let value = event.target.value.replace(/[^0-9.]/g, '');

    const IP = value.split('.');
    const newIP = normalizeIP(IP);

    event.target.value = newIP.join('.');
}

/**
 * IP 입력 필드에서 포커스를 잃었을 때(blur) 호출
 * @param {Event} event : blur 이벤트 객체
 */
export function handleIpBlur(event) {
    let value = event.target.value.trim();

    // 입력 값이 비어있으면 기본 IP 주소로 설정
    if (value === '') {
        event.target.value = DEFAULT_IP;
        return;
    }

    // 마지막에 '.'이 있으면 제거
    if (value.endsWith('.')) {
        value = value.slice(0, -1);
    }

    const IP = value.split('.');
    const newIP = normalizeIP(IP, true);

    event.target.value = newIP.join('.');
}

/**
 * 포트 입력 필드에서 포커스를 잃었을 때(blur) 호출
 * @param {Event} event : blur 이벤트 객체
 */
export function handlePortBlur(event) {
    const input = event.target;
    let value = input.value.trim();

    if (value === '') {
        input.value = DEFAULT_PORT;
    } else {
        normalizeValue(input, DEFAULT_PORT);
    }
}

/**
 * 주어진 문자열이 유효한 IP 주소인지 확인
 * @param {string} ip : 확인할 IP 주소 문자열
 * @returns {boolean} 유효한 IP 주소이면 true, 아니면 false
 */
export function isValidIp(ip) {
    const IPv4 = /^(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$/;
    return IPv4.test(ip);
}

/**
 * 랜덤한 IPv4 주소 생성
 * @returns {string} 랜덤하게 생성된 IP 주소
 */
export function generateRandomIp() {
    let octets = Array.from({ length: 4 }, () => Math.floor(Math.random() * 256));
    // 0.0.0.0 또는 255.255.255.255는 생성 X
    if (octets.every(n => n === 0) || octets.every(n => n === 255)) {
        return generateRandomIp();
    }
    return octets.join('.');
}

/**
 * 주어진 포트 번호가 유효한지 확인
 * @param {string} port : 확인할 포트 번호
 * @returns {boolean} 유효한 포트 번호이면 true, 아니면 false
 */
export function isValidPort(port) {
    const portNum = parseInt(port, 10);
    return !isNaN(portNum) && portNum >= 0 && portNum <= 65535;
}

/**
 * 1024-65535 범위의 랜덤 포트 번호 생성
 * @returns {string} 랜덤하게 생성된 포트 번호
 */
export function generateRandomPort() {
    const minPort = 1024;
    const maxPort = 65535;
    return String(Math.floor(Math.random() * (maxPort - minPort + 1)) + minPort);
}

/**
 * 입력 필드의 값을 숫자 범위 내로 정규화
 * @param {HTMLElement} input : 입력 필드 DOM 요소
 * @param {string} defaultValue : 입력 값이 유효하지 않을 경우 설정할 기본값
 */
export function normalizeValue(input, defaultValue) {
    // 숫자만 남기기
    let value = input.value.replace(/[^0-9]/g, '')
    let num = parseInt(value, 10);

    const min = input.min ? parseInt(input.min, 10) : -Infinity;
    const max = input.max ? parseInt(input.max, 10) : -Infinity;

    // 숫자가 아니거나 비어있으면 기본값으로 설정
    if (isNaN(num) || value.trim() === '') {
        input.value = defaultValue;
    } else {
        // min/max 속성 범위 내로 값 제한
        if (num < min) {
            num = min;
        } else if (num > max) {
            num = max;
        }
        input.value = String(num);
    }
}

/**
 * 현재 UI 상태를 기반으로 공격에 필요한 파라미터 반환
 * '자동' 체크박스가 활성화되어 있으면 랜덤 IP/Port 생성
 * @returns {object} 공격 파라미터 객체
 */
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

/**
 * 현재 시간을 'YYYY-MM-DD HH:MM:SS' 형식의 문자열로 반환
 * @returns {string} 형식화된 현재 시간
 */
function getCurrentTimestamp() {
    const now = new Date();
    const pad = (n) => String(n).padStart(2, '0');
    return `${now.getFullYear()}-${pad(now.getMonth() + 1)}-${pad(now.getDate())} ` +
        `${pad(now.getHours())}:${pad(now.getMinutes())}:${pad(now.getSeconds())}`;
}

// SSE(Server-Sent Events) 연결 설정 및 이벤트 처리
export function connectSSE() {
    if (sse) { //기존 연결이 있으면 닫기
        sse.close();
    }
    sse = new EventSource('/sse'); //새로운 SSE 연결 생성

    //log eventListener: 서버에서 전송된 로그 메시지를 처리
    sse.addEventListener('log', function (event) {
        try {
            const logEntry = JSON.parse(event.data);
            const { level = '', message = '' } = logEntry;

            if (logArea) { //log__description 초기화
                if (logArea.querySelector('.log__description')) {
                    logArea.innerHTML = '';
                }

                //log level에 따른 색상 결정
                let colorClass = 'white';
                if (level === 'ERROR') {
                    colorClass = 'red';
                } else if (level === 'WARNING') {
                    colorClass = 'yellow';
                } else if (level === 'SUCCESS') {
                    colorClass = 'skyblue';
                } else if (level === 'DEBUG') {
                    colorClass = 'gray';
                }

                //메시지를 로그 영역에 추가하고 스크롤을 맨 아래로 내림
                const formattedMessage = `<span class="${colorClass}">${message}</span><br>`;
                logArea.innerHTML += formattedMessage;
                logArea.scrollTop = logArea.scrollHeight;
            }
        } catch (e) {
            console.error("서버에서 로그 메시지를 가져오는 데 실패했습니다:", e);
            if (logArea) {
                const ts = getCurrentTimestamp();
                logArea.innerHTML += `<span class="red">[${ts}][ERROR] 로그 메시지를 가져오는 데 실패했습니다: ${event.data}</span><br>`;
                logArea.scrollTop = logArea.scrollHeight;
            }
        }
    });

    //attack_complete eventListener: 공격 시뮬레이션이 완료되었을 때 호출
    sse.addEventListener('attack_complete', function (event) {
        updateStatus('IDLE', 'green');
        setUIState(false);
    });

    //attack_error eventListener: 공격 시뮬레이션 중 오류가 발생했을 때 호출
    sse.addEventListener('attack_error', function (event) {
        const data = JSON.parse(event.data);
        const time = getCurrentTimestamp();

        if (logArea) logArea.innerHTML += `<span class="red">[${time}][ERROR] ${data.attack_name} 실행 중 오류 발생: ${data.message}</span><br>`;

        updateStatus('ERROR', 'red');
        setUIState(false);
    });

    //onerror eventListener: SSE 연결에 오류가 발생했을 때 호출
    sse.onerror = function (error) {
        const time = getCurrentTimestamp();

        console.error('SSE connection failed:', error);

        if (logArea) logArea.innerHTML += `<span class="red">[${time}][ERROR] SSE connection failed.</span><br>`;
        sse.close();

        isRun = false;
        updateStatus('ERROR', 'red');
        setUIState(false);
    };
}

/**
 * 공격 시뮬레이션 시작
 * @param {object} moduleConfig - 선택된 모듈의 설정 객체
 */
export async function startAttack(moduleConfig) {
    if (isRun) {
        console.warn("이미 공격이 실행 중입니다.");
        return;
    }

    setUIState(true);
    closeNav();

    // 서버로 전송할 요청 본문 생성
    const requestBody = {
        attack_name: moduleConfig.attack_name,
        target_url: moduleConfig.target_url,
        attacker_ip: moduleConfig.attacker_ip,
        attacker_port: moduleConfig.attacker_port,
        ...moduleConfig, // 모듈별 추가 설정값
    };

    console.debug('requestBody 출력 결과', requestBody);

    try {
        updateStatus('RUNNING', 'orange');

        const response = await fetch(`/${moduleConfig.attack_name}/start`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(requestBody)
        });

        const result = await response.json();
        console.debug('서버 응답:', result);

        if (result.status !== 'success') {
            console.error('공격 시작 요청 실패:', result.message);
            updateStatus('ERROR', 'red');
            setUIState(false);
        } else {
            console.debug('공격 시작 요청 성공:', result.message);
        }
    } catch (error) {
        console.error('Module 호출 중 오류 발생:', error);
        updateStatus('ERROR', 'red');
        setUIState(false);
    }
}

// 공격 시뮬레이션 중지
export async function stopAttack() {
    updateStatus('STOP', 'yellow');
    setUIState(false);

    try {
        // 현재 활성화된 모듈의 이름을 가져옴
        const activeModule = document.querySelector('.sidebar a.active').dataset.module;

        if (!activeModule) {
            console.error("실행 중인 모듈을 찾을 수 없습니다");
            updateStatus('ERROR', 'red');
            return;
        }

        const url = `/${activeModule}/stop`;
        const response = await fetch(url, { method: 'POST' });

        if (response.ok) { // 응답 상태 코드가 200번대인지 확인
            const result = await response.json();
            console.debug('공격 중지 요청 성공:', result.message);
            updateStatus('IDLE', 'green');
        } else {
            // 응답이 성공적이지 않을 경우, 텍스트로 오류 메시지 출력
            const errorText = await response.text();
            console.error('공격 중지 요청 실패:', errorText);
            updateStatus('ERROR', 'red');
        }
    } catch (error) {
        console.error('공격 중지 요청 호출 중 오류 발생:', error);
        updateStatus('ERROR', 'red');
    } finally {
        // 중지 요청 후 모듈별 UI 상태 업데이트 함수 호출
        if (window.currentModule) {
            const updateFuncName = `update${window.currentModule.charAt(0).toUpperCase() + window.currentModule.slice(1)}ModuleUIState`;
            if (window[updateFuncName] && typeof window[updateFuncName] === 'function') {
                window[updateFuncName]();
            }
        }
    }
}