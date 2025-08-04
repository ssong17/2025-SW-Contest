// static/js/main.js

import { 
    handleIpInput, handleIpBlur, 
    normalizeValue,
    openNav, closeNav,
    updateStatus, 
    setUIState,
    startAttack,
    stopAttack,
    initUtils,
    DEFAULT_IP,
} from './utils.js';

let currentModule = null;

window.openNav = openNav;
window.closeNav = closeNav;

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

        currentModule = moduleName;

        setUIState(false);

        const scripts = displayArea.querySelectorAll('script'); //script 태그 찾기
        scripts.forEach(oldScript => {
            const newScript = document.createElement('script');

            Array.from(oldScript.attributes).forEach(attr => { //기존 script 속성 복사
                newScript.setAttribute(attr.name, attr.value);
            });
            
            if (oldScript.src) {
                newScript.src = oldScript.src;
            } else {
                newScript.textContent = oldScript.textContent; //스크립트 내용 복사
            }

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

document.addEventListener('DOMContentLoaded', () => {
    console.debug('main.js 파일 로드 및 실행 시작');

    const mainContent = document.getElementById('mainContent').querySelector('.main__module-container');
    const sidebarLink = document.querySelectorAll('.sidebar a[data-module]');
    
    const elements = {
        startButton: document.querySelector('.bottom-bar__start-button'),
        stopButton: document.querySelector('.bottom-bar__stop-button'),
        autoCheckbox: document.getElementById('autoCheckbox'),
        ipInput: document.getElementById('ipInput'),
        portInput: document.getElementById('portInput'),
        targetInput: document.getElementById('targetInput'),
        statusMessage: document.getElementById('statusMessage'),
        logOutput: document.getElementById('log'),
        sidebarLink: sidebarLink,
        hamburgerMenu: document.querySelector('.header__hamburger-menu')
    };
    
    initUtils(elements); //utils.js 초기화

    if (elements.ipInput) {
        elements.ipInput.addEventListener('input', handleIpInput);
        elements.ipInput.addEventListener('blur', handleIpBlur);
    }
    if (elements.portInput) {
        elements.portInput.addEventListener('input', (event) => {
            normalizeValue(event.target);
        });
        elements.portInput.addEventListener('blur', (event) => {
            normalizeValue(event.target);
        });
    }

    if (elements.autoCheckbox) {
        elements.autoCheckbox.addEventListener('change', () => {
            const inputDisable = elements.autoCheckbox.checked;
            if (elements.ipInput) elements.ipInput.disabled = inputDisable;
            if (elements.portInput) elements.portInput.disabled = inputDisable;
            if (inputDisable) {
                if (elements.ipInput) elements.ipInput.value = DEFAULT_IP;
            }
        })
    }

    //버튼 이벤트 리스너 연결
    if (elements.startButton) {
        elements.startButton.addEventListener('click', async () => {
            if (!window.getModuleConfig || typeof window.getModuleConfig !== 'function') {
                console.error("공격 모듈의 설정값을 가져오는 함수가 없습니다.");
                updateStatus('ERROR', 'red');
                return;
            }
            const moduleConfig = window.getModuleConfig();
            
            await startAttack({ ...moduleConfig, attack_name: currentModule });
        });
    }
    if (elements.stopButton) elements.stopButton.addEventListener('click', stopAttack);

    //초기화
    sidebarNavigation(sidebarLink, mainContent);
    setUIState(false);
});