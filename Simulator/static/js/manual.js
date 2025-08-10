// Simulator/static/js/manual.js

import { setUIState, isRun } from './utils.js';

let elements = {};
let isInitialized = false;

// 모듈별 설정값을 객체로 반환
window.getModuleConfig = function () {
    if (!isInitialized) {
        console.error("Manual module 요소가 초기화되지 않았습니다.");
        return { types: [] };
    }

    const command = elements.selfCommand.value.trim();
    if (!command) {
        console.warn("명령어가 입력되지 않았습니다.");
        return { types: [] };
    }

    const types = ['manual'];
    const config = { types, selfCommand: command };
    console.debug("getModuleConfig return:", config);
    return config;
}

// 모듈 내부 UI 활성/비활성화 상태 변경
window.updateManualModuleUIState = function () {
    if (!isInitialized) return;
    setUIState(isRun);
}

// 모듈 초기화
window.initManualModule = function () {
    if (isInitialized) return;

    elements = {
        selfCommand: document.getElementById('SelfCommand')
    };

    if (elements.selfCommand) {
        elements.selfCommand.addEventListener('input', () => {
            window.updateManualModuleUIState();
        });
        elements.selfCommand.value = '';
    }

    isInitialized = true;
    window.updateManualModuleUIState();
}