// static/js/main.js

console.debug("main.js 파일 로드 및 실행 시작");

const DEFAULT_IP = '0.0.0.0';
const DEFAULT_PORT = '1024';

let isRun = false;

function openNav() { //Sidebar 열기
    document.getElementById("sidebar").style.width = "12.5rem";
}

function closeNav() { //Sidebar 닫기
    document.getElementById("sidebar").style.width = "0rem";
}

// 페이지 우측 상단 Status 업데이트
function updateStatus(statusText, statusType = 'green') {
    const statusMessage = document.getElementById('statusMessage'); 

    if (statusMessage) {
        statusMessage.textContent = statusText;
        statusMessage.classList.remove('green', 'orange', 'red');
        statusMessage.classList.add(statusType);
    }
}

function normalizeIP(IP, isBlur = false) { //IP 보정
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

function handleIpInput(event) { //IP 실시간 입력 보정
    let value = event.target.value.replace(/[^0-9.]/g, ''); //숫자, . 외 문자 제거

    const IP = value.split('.');
    const newIP = normalizeIP(IP);
   
    event.target.value = newIP.join('.'); //IP 값 반환
}

function handleIpBlur(event) { //IP 입력 후 보정 (Blur 경우)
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

function isValidIp(ip) { //IP 형식 유효성 검사
    const IPv4 = /^(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$/;
    return IPv4.test(ip);
}

function generateRandomIp() { //랜덤 IP 생성
    let octets = Array.from({length: 4}, () => Math.floor(Math.random() * 256));
    if (octets.every(n => n === 0) || octets.every(n => n === 255)) {
        return generateRandomIp(); // 0.0.0.0 또는 255.255.255.255 제외
    }
    return octets.join('.');
}

function isValidPort(port) { //Port 유효성 검사
    const portNum = parseInt(port, 10);

    return !isNaN(portNum) && portNum >= 0 && portNum <= 65535;
}

function handlePortInput(event) { //Prot 실시간 입력 보정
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

function handlePortBlur(event) { //Port 입력 후 보정 (Blur 경우)
    if (event.target.value.trim() === '') {
        event.target.value = DEFAULT_PORT;
    }
}

function generateRandomPort() { //랜덤 Port 생성 (Well-Known Port 제외)
    const minPort = 1024;
    const maxPort = 65535;
    return String(Math.floor(Math.random() * (maxPort - minPort + 1)) + minPort);
}

//IP, Port, 체크박스 활성화/비활성화 관리
function setIpPortCheckboxState(autoCheckbox, ipInput, portInput, targetInput, isRun) {
    if (autoCheckbox) autoCheckbox.disabled = isRun; //Checkbox
    if (targetInput) targetInput.disabled = isRun; //Target

    const inputDisable = (autoCheckbox && autoCheckbox.checked) || isRun; 
    //입력 필드 (IP, Port)
    if (ipInput) ipInput.disabled = inputDisable; 
    if (portInput) portInput.disabled = inputDisable;

    if (!isRun && autoCheckbox && autoCheckbox.checked) {
        if (ipInput) ipInput.value = DEFAULT_IP;
        if (portInput) portInput.value = DEFAULT_PORT;
    }
}

//시작, 중지 버튼 활성화 여부 결정
function setButtonState(startButton, stopButton, isRun) {
    if (startButton) startButton.disabled = isRun;
    if (stopButton) stopButton.disabled = !isRun;
}

//햄버거 메뉴 상테 제어
function setHamburgerMenuState(isRun) {
    const hamburgerMenu = document.querySelector('.header__hamburger-menu');
    const sidebar = document.getElementById('sidebar');

    if (hamburgerMenu) {
        hamburgerMenu.classList.toggle('disabled', isRun); //비활성화 스타일 적용
        hamburgerMenu.style.pointerEvents = isRun ? 'none' : ''; //마우스 이벤트 반응 결정
        hamburgerMenu.style.cursor = isRun ? 'not-allowed' : ''; //마우스 커서 변경
    }

    if (isRun && sidebar && sidebar.style.width !== '0rem') {
        closeNav();
    }
}

//사이드바 네비게이션 초기화 및 제어
function sidebarNavigation(moduleLinker, displayArea) {
    const initModule = document.querySelector('.sidebar a.active'); //활성화 모듈 확인

    if (initModule) { //활성화 모듈이 있는 경우 해당 모듈 로드
        moduleLoader(initModule.dataset.module, displayArea);
    }

    moduleLinker.forEach(link => {
        link.addEventListener('click', async (event) => {
            event.preventDefault(); //기본 페이지 이동 방지

            moduleLinker.forEach(l => l.classList.remove('active')); //active 제거
            event.target.classList.add('active'); //클릭 된 곳에 active 활성화

            await moduleLoader(event.target.dataset.module, displayArea); //클릭 된 모듈 로드

            closeNav();
        });
    });
}

//module 로드 및 스크립트 처리
async function moduleLoader(moduleName, displayArea) {
    try {
        updateStatus('LOADING', 'orange'); 

        const response = await fetch(`/modules/${moduleName}`); //module data 요청

        if (!response.ok) throw new Error(`HTTP error! status: ${response.status}`); //응답 상태 확인

        const html = await response.text(); //응답 부분 파싱
        displayArea.innerHTML = html; //HTML 콘텐츠 삽입

        const scripts = displayArea.querySelectorAll('script'); //script 태그 찾기

        scripts.forEach(oldScript => {
            const newScript = document.createElement('script');

            Array.from(oldScript.attributes).forEach(attr => { //기존 script 속성 복사
                newScript.setAttribute(attr.name, attr.value);
            });

            newScript.textContent = oldScript.textContent; //스크립트 내용 복사

            oldScript.remove(); //기존 스크립트 태그 제거
            displayArea.appendChild(newScript); //새로운 스크립트 태그 DOM에 삽입
        });

        console.debug(`모듈 '${moduleName}' 로드 완료.`);
        updateStatus('IDLE', 'green');
    } catch (error) {
        console.error(`모듈 '${moduleName}' 로드 실패:`, error);
        displayArea.innerHTML = `<p style="color: red;">모듈 '${moduleName}'을(를) 로드하는 데 실패했습니다.<br>:${error.message}</p>`;
        updateStatus('ERROR', 'red');
    }
}

//IP, Port 설정 토글 처리
function autoIpPortToggle(autoCheckbox, ipInput, portInput, targetInput) {
    autoCheckbox.addEventListener('change', () => {
        setIpPortCheckboxState(autoCheckbox, ipInput, portInput, targetInput, false);
    });
}

//실행 버튼 클릭
function startButtonClick(autoCheckbox, ipInput, portInput, targetInput, startButton, stopButton) {
    console.debug("실행 버튼 클릭");

    let currentIp, currentPort;

    if (autoCheckbox.checked) { //자동 체크되어 있는 경우
        ipInput.value = generateRandomIp();
        portInput.value = generateRandomPort();
    }

    currentIp = ipInput.value;
    currentPort = portInput.value;

    console.debug(`IP: ${currentIp} / Port: ${currentPort}`);

    if (!isValidIp(currentIp) || !isValidPort(currentPort)) {
        console.warn("유효한 값(IP 주소, Port 번호)을 입력해주세요.");
        updateStatus('ERROR', 'red');
        return;
    }

    isRun = true; 
    updateStatus('RUNNING', 'orange');

    //비활성화 설정
    setButtonState(startButton, stopButton, isRun);
    setIpPortCheckboxState(autoCheckbox, ipInput, portInput, targetInput, isRun)
    setHamburgerMenuState(isRun); //햄버거 메뉴 잠금
}

//중지 버튼 클릭
function stopButtonClick(autoCheckbox, ipInput, portInput, targetInput, startButton, stopButton) {
    console.debug("중지 버튼 클릭!");

    isRun = false;

    updateStatus('STOP', 'red');

    //활성화 설정
    setButtonState(startButton, stopButton, isRun);
    setIpPortCheckboxState(autoCheckbox, ipInput, portInput, targetInput, isRun)

    setHamburgerMenuState(isRun); //햄버거 메뉴 잠금
}

document.addEventListener('DOMContentLoaded', () => {
    const mainContent = document.getElementById('mainContent').querySelector('.main__module-container');
    const sidebarLink = document.querySelectorAll('.sidebar a[data-module]');
    const autoCheckbox = document.getElementById('autoCheckbox');

    const ipInput = document.getElementById('ipInput');
    const portInput = document.getElementById('portInput');
    const targetInput = document.getElementById('targetInput');

    const startButton = document.querySelector('.bottom-bar__start-button');
    const stopButton = document.querySelector('.bottom-bar__stop-button');

    if (ipInput) {
        ipInput.addEventListener('input', handleIpInput);
        ipInput.addEventListener('blur', handleIpBlur);
    }
    if (portInput) {
        portInput.addEventListener('input', handlePortInput);
        portInput.addEventListener('blur', handlePortBlur);
    }

    sidebarNavigation(sidebarLink, mainContent)

    if (autoCheckbox && ipInput && portInput && targetInput) {
        autoCheckbox.addEventListener('change', () => {
            setIpPortCheckboxState(autoCheckbox, ipInput, portInput, targetInput, isRun)
        }
);}

    if (startButton) {
        startButton.addEventListener('click', () => {
            startButtonClick(autoCheckbox, ipInput, portInput, targetInput, startButton, stopButton);
        });
    }

    if (stopButton) {
        stopButton.addEventListener('click', () => {
            stopButtonClick(autoCheckbox, ipInput, portInput, targetInput, startButton, stopButton);
        });
    }

    setButtonState(startButton, stopButton, false); //버튼 초기화

    if (targetInput) targetInput.disabled = false; //타겟 입력 활성화
});