// Simulator/static/js/generic.js

import {
    setUIState,
    isRun
} from './utils.js';

let elements = {};

// 모듈별 설정값을 객체로 반환
window.getModuleConfig = function () {
    if (Object.keys(elements).length === 0) {
        console.error("Generic module 요소가 초기화 되지 않았습니다.");
        return { types: [] };
    }

    const types = [];
    const config = {};

    if (elements.netcat.checked) types.push('netcat');
    if (elements.socat.checked) types.push('socat');
    if (elements.rsync.checked) types.push('rsync');

    config.types = types;
    console.debug("getModuleConfig return:", config);
    return config;
}

// 모듈 내부 UI 활성/비활성화 상태 변경
window.updateGenericModuleUIState = function () {
    if (!elements.allGeneric) return;

    elements.allGeneric.forEach(checkbox => {
        checkbox.disabled = isRun;
    });
}

// 모듈 초기화
window.initGenericModule = function () {
    elements = {
        netcat: document.getElementById('netcat'),
        socat: document.getElementById('socat'),
        rsync: document.getElementById('rsync')
    };

    elements.allGeneric = [elements.netcat, elements.socat, elements.rsync];

    elements.allGeneric.forEach(check => {
        if (check) {
            check.addEventListener('change', () => {
                setUIState(isRun);
            });
        }
    });

    elements.allGeneric.forEach(check => {
        if (check) check.checked = false;
    });

    window.updateGenericModuleUIState();
}