// Simulator/static/js/main.js

import {
    handleIpInput, handleIpBlur,
    handlePortBlur,
    normalizeValue,
    updateStatus,
    setUIState,
    startAttack,
    stopAttack,
    initUtils,
    isRun,
    getAttackParams,
} from './utils.js';

let elements = {}; // DOM 요소를 저장할 객체

// 전역 변수 및 함수
window.currentModule = null; // 현재 로드된 모듈 이름
window.openNav = openNav; // 사이드바 열기 함수
window.closeNav = closeNav; // 사이드바 닫기 함수

// 사이드바 열기
export function openNav() {
    if (!isRun) {
        document.getElementById("sidebar").style.width = "12.5rem";
    }
}

// 사이드바 닫기
export function closeNav() {
    document.getElementById("sidebar").style.width = "0rem";
}

/**
 * 사이드바 메뉴 클릭 이벤트를 처리 및 모듈 로드
 * @param {NodeList} moduleLinker : 사이드바의 모듈 링크
 * @param {HTMLElement} displayArea : 모듈 별 HTML이 로드될 영역
 */
function sidebarNavigation(moduleLinker, displayArea) {
    moduleLinker.forEach(link => {
        link.addEventListener('click', async (event) => {
            event.preventDefault();
            moduleLinker.forEach(l => l.classList.remove('active'));
            event.target.classList.add('active');

            await moduleLoader(event.target.dataset.module, displayArea); //클릭 된 모듈 로드
            closeNav();
        });
    });
}

/**
 * 서버에서 모듈의 HTML을 가져와 동적으로 페이지에 삽입
 * @param {string} moduleName : 로드할 모듈의 이름
 * @param {HTMLElement} displayArea : 모듈이 표시될 DOM 요소
 */
async function moduleLoader(moduleName, displayArea) {
    try {
        updateStatus('LOADING', 'orange');

        // 서버에 모듈 HTML 요청
        const response = await fetch(`/modules/${moduleName}`);
        if (!response.ok) throw new Error(`HTTP error! status: ${response.status}`);

        const html = await response.text();

        // 이전에 로드된 스크립트 제거
        const oldScripts = document.body.querySelectorAll('script[type="module"]');
        oldScripts.forEach(script => script.remove());

        // HTML 콘텐츠를 표시 영역에 삽입
        displayArea.innerHTML = html;
        window.currentModule = moduleName;

        // 삽입된 HTML 내의 스크립트들을 동적으로 실행
        const loadedScripts = displayArea.querySelectorAll('script');
        const scriptPromises = [];

        loadedScripts.forEach(oldScript => {
            const newScript = document.createElement('script');

            // 기존 스크립트의 속성을 새 스크립트에 복사
            Array.from(oldScript.attributes).forEach(attr => {
                newScript.setAttribute(attr.name, attr.value);
            });

            if (oldScript.src) {
                const scriptLoadPromise = new Promise((resolve, reject) => {
                    newScript.onload = () => {
                        console.debug(`스크립트 로드 완료: ${oldScript.src}`);
                        resolve();
                    }
                    newScript.onerror = () => reject(new Error(`스크립트 로드 실패: ${oldScript.src}`));
                    newScript.src = oldScript.src;
                });
                scriptPromises.push(scriptLoadPromise);
            } else {
                newScript.textContent = oldScript.textContent;
            }

            oldScript.remove(); // 기존 스크립트 제거
            document.body.appendChild(newScript); // 새 스크립트 추가
        });

        // 모든 스크립트가 로드될 때까지 기다림
        await Promise.all(scriptPromises);
        console.debug(`모듈 '${moduleName}' 로드 완료.`);

        // 새로 로드된 모듈의 logArea를 elements 객체에 할당
        elements.logArea = document.getElementById('logArea');
        initUtils(elements);

        // 모듈별 초기화 함수 동적 호출
        const initFuncName = `init${moduleName.charAt(0).toUpperCase() + moduleName.slice(1)}Module`;
        if (window[initFuncName] && typeof window[initFuncName] === 'function') {
            console.debug(`모듈 초기화 함수 호출: ${initFuncName}`);
            window[initFuncName]();
        }

        //모듈별 UI 상태 업데이트 함수 동적 호출
        const updateFuncName = `update${moduleName.charAt(0).toUpperCase() + moduleName.slice(1)}ModuleUIState`;
        if (window[updateFuncName] && typeof window[updateFuncName] === 'function') {
            console.debug(`모듈 로드 후, ${updateFuncName} 함수를 호출합니다.`);
            window[updateFuncName]();
        } else {
            setUIState(false);
        }

        setUIState(isRun);
        updateStatus('IDLE', 'green');
    } catch (error) {
        console.error(`모듈 '${moduleName}' 로드 실패:`, error);
        displayArea.innerHTML = `<p style="color: red;">모듈 '${moduleName}'을(를) 로드하는 데 실패했습니다.<br>:${error.message}</p>`;
        updateStatus('ERROR', 'red');
        setUIState(false);
        closeNav();
    }
}

// DOM 콘텐츠가 모두 로드된 다음 실행되는 이벤트 리스너
document.addEventListener('DOMContentLoaded', () => {
    console.debug('main.js 파일 로드 및 실행 시작');

    const mainContent = document.getElementById('mainContent').querySelector('.main__module-container');
    const sidebarLink = document.querySelectorAll('.sidebar a[data-module]');

    // 모든 DOM 요소를 elements 객체에 할당
    elements = {
        startButton: document.querySelector('.bottom-bar__start-button'),
        stopButton: document.querySelector('.bottom-bar__stop-button'),
        autoCheckbox: document.getElementById('autoCheckbox'),
        ipInput: document.getElementById('ipInput'),
        portInput: document.getElementById('portInput'),
        targetInput: document.getElementById('targetInput'),
        statusMessage: document.getElementById('statusMessage'),
        logArea: document.getElementById('logArea'),
        sidebarLink: sidebarLink,
        hamburgerMenu: document.querySelector('.header__hamburger-menu')
    };

    initUtils(elements); // 유틸리티 함수 초기화

    // 이벤트 리스너 설정
    if (elements.ipInput) {
        elements.ipInput.addEventListener('input', handleIpInput);
        elements.ipInput.addEventListener('blur', handleIpBlur);
    }
    if (elements.portInput) {
        elements.portInput.addEventListener('input', (event) => {
            normalizeValue(event.target);
        });
        elements.portInput.addEventListener('blur', handlePortBlur);
    }
    if (elements.autoCheckbox) {
        elements.autoCheckbox.addEventListener('change', () => {
            const inputDisable = elements.autoCheckbox.checked;
            if (elements.ipInput) elements.ipInput.disabled = inputDisable;
            if (elements.portInput) elements.portInput.disabled = inputDisable;
            setUIState(isRun);
        })
    }
    if (elements.targetInput) {
        elements.targetInput.addEventListener('input', () => {
            setUIState(isRun);
        });
    }

    if (elements.startButton) {
        elements.startButton.addEventListener('click', async () => {
            //window.currentModule이 유효한지 먼저 확인
            if (!window.currentModule) {
                console.error("선택된 모듈이 없습니다.");
                updateStatus('ERROR', 'red');
                return;
            }

            // 모듈별 설정값을 가져오는 함수가 있는지 확인
            if (!window.getModuleConfig || typeof window.getModuleConfig !== 'function') {
                console.error("공격 모듈의 설정값을 가져오는 함수가 없습니다.");
                updateStatus('ERROR', 'red');
                return;
            }

            const moduleConfig = window.getModuleConfig();
            // 선택된 공격 타입이 있는지 확인
            if (!moduleConfig.types || moduleConfig.types.length === 0) {
                console.error("선택된 공격 타입이 없습니다.");
                updateStatus('ERROR', 'red');
                return;
            }

            const attackParams = getAttackParams();
            // 최종 공격 설정 객체 생성
            const fullConfig = {
                ...moduleConfig,
                attack_name: window.currentModule,
                target_url: attackParams.target,
                attacker_ip: attackParams.ip,
                attacker_port: attackParams.port,
                enable_packet_modification: attackParams.enable_packet_modification
            };

            await startAttack(fullConfig);
        });
    }
    if (elements.stopButton) {
        elements.stopButton.addEventListener('click', async () => {
            //window.currentModule이 유효한지 먼저 확인
            if (!window.currentModule) {
                console.error("실행 중인 모듈을 찾을 수 없습니다");
                updateStatus('ERROR', 'red');
                return;
            } await stopAttack();
        });
    }

    sidebarNavigation(sidebarLink, mainContent);
    setUIState(false);
});