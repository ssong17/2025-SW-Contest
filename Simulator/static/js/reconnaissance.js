// Simulator/static/js/reconnaissance.js

import {
    setUIState,
    isRun
} from './utils.js';

let elements = {};

// 모듈별 설정값을 객체로 반환
window.getModuleConfig = function () {
    if (Object.keys(elements).length === 0) {
        console.error("Reconnaissance module 요소가 초기화 되지 않았습니다.");
        return { types: [] };
    }

    const types = [];
    const config = {};

    if (elements.gobuster.checked) types.push('gobuster');
    if (elements.nikto.checked) types.push('nikto');
    if (elements.nmap.checked) types.push('nmap');

    config.types = types;
    console.debug("getModuleConfig return:", config);
    return config;
}

// 모듈 내부 UI 활성/비활성화 상태 변경
window.updateReconnaissanceModuleUIState = function () {
    if (!elements.allRecon) return;

    // isRun 상태에 따라 상태 변경
    elements.allRecon.forEach(checkbox => {
        checkbox.disabled = isRun;
    });
}

//모듈 초기화
window.initReconnaissanceModule = function () {
    elements = {
        gobuster: document.getElementById('gobuster'),
        nikto: document.getElementById('nikto'),
        nmap: document.getElementById('nmap'),
    };

    elements.allRecon = [elements.gobuster, elements.nikto, elements.nmap];

    elements.allRecon.forEach(check => {
        if (check) {
            check.addEventListener('change', () => {
                setUIState(isRun);
            });
        }
    });

    elements.allRecon.forEach(check => {
        if (check) check.checked = false;
    });

    window.updateReconnaissanceModuleUIState();
}
