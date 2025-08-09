// Simulator/static/js/analysis.js

import {
    setUIState,
    isRun
} from './utils.js';

let elements = {};

// 모듈별 설정값을 객체로 반환
window.getModuleConfig = function () {
    if (Object.keys(elements).length === 0) {
        console.error("Analysis module 요소가 초기화 되지 않았습니다.");
        return { types: [] };
    }

    const types = [];
    const config = {};

    if (elements.nuclei.checked) types.push('nuclei');
    if (elements.wapiti.checked) types.push('wapiti');

    config.types = types;
    console.debug("getModuleConfig return:", config);
    return config;
}

// 모듈 내부 UI 활성/비활성화 상태 변경
window.updateAnalysisModuleUIState = function () {
    if (!elements.allAnalysis) return;

    elements.allAnalysis.forEach(checkbox => {
        checkbox.disabled = isRun;
    });
}

// 모듈 초기화
window.initAnalysisModule = function () {
    elements = {
        nuclei: document.getElementById('nuclei'),
        wapiti: document.getElementById('wapiti'),
    };

    elements.allAnalysis = [elements.nuclei, elements.wapiti];

    elements.allAnalysis.forEach(check => {
        if (check) {
            check.addEventListener('change', () => {
                setUIState(isRun);
            });
        }
    });

    elements.allAnalysis.forEach(check => {
        if (check) check.checked = false;
    });

    window.updateAnalysisModuleUIState();
}