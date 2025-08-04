// Simulator/static/js/reconnaissance.js

import {
    setUIState,
    normalizeValue,
    isRun
} from './utils.js';

let elements = {};

// 모듈별 설정값을 객체로 반환
function getModuleConfig() {
    const config = {
        httpRecon: elements.httpRecon.checked,
        portScan: elements.portScan.checked,
        osFp: elements.osFp.checked,
    };

    if (elements.defaultCheckbox.checked) {
        config.maxConcurrency = 20;
        config.maxPortCount = 50;
        config.maxTime = 3000;
    } else {
        if (elements.httpRecon.checked || elements.portScan.checked) {
            config.maxConcurrency = parseInt(elements.maxConcurrency.value, 10);
        }
        if (elements.portScan.checked) {
            config.maxPortCount = parseInt(elements.maxPortCount.value, 10);
        }
        if (elements.httpRecon.checked || elements.osFp.checked) {
            config.maxTime = parseInt(elements.maxTime.value, 10);
        }
    }
    return config;
}
window.getModuleConfig = getModuleConfig;

// 모듈 내부 UI(옵션 입력 필드)의 활성/비활성화 상태를 업데이트
function updateModuleUIState() {
    if (!elements.allRecon) return;

    if (isRun) {
        elements.allRecon.forEach(option => option.disabled = true);
        elements.defaultCheckbox.disabled = true;
        elements.allOption.forEach(option => option.disabled = true);
        return;
    }

    elements.allRecon.forEach(option => option.disabled = false);

    const isReconChecked = elements.allRecon.some(check => check.checked);
    const isDefaultChecked = elements.defaultCheckbox.checked;

    elements.defaultCheckbox.disabled = !isReconChecked;

    setUIState(false, !isReconChecked);

    if (!isReconChecked || isDefaultChecked) {
        elements.allOption.forEach(option => option.disabled = true);
        return;
    } 
    
    // 각 기능 선택 여부에 따라 옵션 개별 활성화
    const isHttpReconChecked = elements.httpRecon.checked;
    const isPortScanChecked = elements.portScan.checked;
    const isOsFpChecked = elements.osFp.checked;

    elements.maxConcurrency.disabled = !(isHttpReconChecked || isPortScanChecked);
    elements.maxTime.disabled = !(isHttpReconChecked || isOsFpChecked);
    elements.maxPortCount.disabled = !isPortScanChecked;
}
window.updateReconnaissanceModuleUIState = updateModuleUIState;

//모듈 초기화
function initModule() {
    // DOM 요소들을 elements 객체에 할당
    elements = {
        httpRecon: document.getElementById('httpRecon'),
        portScan: document.getElementById('portScan'),
        osFp: document.getElementById('osFp'),
        defaultCheckbox: document.getElementById('defaultCheckbox'),
        maxPortCount: document.getElementById('maxPortCount'),
        maxConcurrency: document.getElementById('maxConcurrency'),
        maxTime: document.getElementById('maxTime')
    };

    elements.allRecon = [elements.httpRecon, elements.portScan, elements.osFp];
    elements.allOption = [elements.maxConcurrency, elements.maxPortCount, elements.maxTime];

    // 이벤트 리스너 추가
    const addListeners = (target) => {
        if (target) {
            target.addEventListener('change', () => {
                updateModuleUIState();
            });
        }
    };
    
    elements.allRecon.forEach(check => addListeners(check));
    addListeners(elements.defaultCheckbox);

    elements.allOption.forEach(input => {
        input.addEventListener('input', (event) => normalizeValue(event.target));
        input.addEventListener('blur', (event) => {
            normalizeValue(event.target, event.target.defaultValue);
            updateModuleUIState();
        });
    });

    // 초기 상태 설정
    elements.allRecon.forEach(check => check.checked = false);
    elements.defaultCheckbox.checked = false;

    // 초기화 직후, 모듈 UI와 전역 UI 상태를 한 번에 업데이트합니다.
    setUIState(false);
    updateModuleUIState();
}
window.initReconnaissanceModule = initModule;
