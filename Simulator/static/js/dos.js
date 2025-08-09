// Simulator/static/js/dos.js

import {
    setUIState,
    isRun
} from './utils.js';

let elements = {};

// 모듈별 설정값을 객체로 반환
window.getModuleConfig = function () {
    if (Object.keys(elements).length === 0) {
        console.error("DoS module 요소가 초기화 되지 않았습니다.");
        return { types: [] };
    }

    const types = [];
    const config = {};

    if (elements.hping3.checked) types.push('hping3');
    if (elements.slowloris.checked) types.push('slowloris');
    if (elements.goldeneye.checked) types.push('goldeneye');

    config.types = types;
    console.debug("getModuleConfig return:", config);
    return config;
}

// 모듈 내부 UI 활성/비활성화 상태 변경
window.updateDosModuleUIState = function () {
    if (!elements.allDos) return;

    elements.allDos.forEach(checkbox => {
        checkbox.disabled = isRun;
    });
}

// 모듈 초기화
window.initDosModule = function () {
    elements = {
        hping3: document.getElementById('hping3'),
        slowloris: document.getElementById('slowloris'),
        goldeneye: document.getElementById('goldeneye')
    };

    elements.allDos = [elements.hping3, elements.slowloris, elements.goldeneye];

    elements.allDos.forEach(check => {
        if (check) {
            check.addEventListener('change', () => {
                setUIState(isRun);
            });
        }
    });

    elements.allDos.forEach(check => {
        if (check) check.checked = false;
    });

    window.updateDosModuleUIState();
}