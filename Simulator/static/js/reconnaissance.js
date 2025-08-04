// Simulator/static/js/reconnaissance.js

import {
    getAttackParams,
    startAttack,
    stopAttack,
    normalizeValue
} from './utils.js'

const startButton = document.getElementById('startButton');
const stopButton = document.getElementById('stopButton');
const logArea = document.getElementById('logArea');

const httpRecon = document.getElementById('httpRecon');
const portScan = document.getElementById('portScan');
const osFp = document.getElementById('osFp');
const defaultCheckbox = document.getElementById('defaultCheckbox');

const maxPortCount = document.getElementById('maxPortCount')
const maxConcurrency = document.getElementById('maxConcurrency')
const maxTime = document.getElementById("maxTime")

const allRecon = [httpRecon, portScan, osFp];
const allOption = [maxConcurrency, maxPortCount, maxTime];

//로그 화면에 표시
function printLog(message) {
    if (logArea) {
        //기존 설명 문구 제거
        const description = logArea.querySelector('.log__description');
        if (description) {
            description.remove();
        }

        const logEntry = document.createElement('p');
        logEntry.textContent = `> ${message}`;
        logArea.appendChild(logEntry);

        logArea.scrollTo = logArea.scrollHeight;
    }
}
function getModuleConfig() {
    const config = {
        reconTypes: [],
        httpRecon: httpRecon.checked,
        portScan: portScan.checked,
        osFp: osFp.checked,

        attack_name: 'Reconnaissance'
    };

    if (defaultCheckbox.checked) {

    }

    if (httpRecon.checked || portScan.checked) config.maxConcurrency = parseInt(maxConcurrency.value, 10);
    if (portScan.checked) config.maxPortCount = parseInt(maxPortCount.value, 10);
    if (httpRecon.checked || osFp.checked) config.maxTime = parseInt(maxTime.value, 10);

    return config;
}

window.getModuleConfig = getModuleConfig;

function updateUIState() {
    const reconChecked = allRecon.some(check => check.checked);
    if (startButton) {
        startButton.disabled = !(reconChecked);
    }

    if (defaultCheckbox.checked) {
        allOption.forEach(option => option.disabled = true);
    } else { //선택 공격에 따라 활성화
        const isHttpReconChecked = httpRecon.checked;
        const isPortScanChecked = portScan.checked;
        const isOsFpChecked = osFp.checked;

        maxConcurrency.disabled = !(isHttpReconChecked || isPortScanChecked);
        maxTime.disabled = !(isHttpReconChecked || isOsFpChecked);
        maxPortCount.disabled = !isPortScanChecked;
    }
}

document.addEventListener('DOMContentLoaded', () => {
    //에빈트 리스너 추가
    allRecon.forEach(check => {
        check.addEventListener('change', () => {
            updateUIState();
        })
    })

    if (defaultCheckbox) {
        defaultCheckbox.addEventListener('change', () => {
            updateUIState();
        })
    }

    const numberInputs = [maxPortCount, maxConcurrency, maxTime];
    numberInputs.forEach(input => {
        input.addEventListener('input', (event) => {
            normalizeValue(event.target);
        });

        input.addEventListener('blur', (event) => {
            normalizeValue(event.target);
        });
    });

    //시작 버튼
    if (startButton) {
        startButton.addEventListener('click', async () => {
            await startAttack({
                ...getAttackParams(), // <-- 이 부분 추가
                ...getModuleConfig()
            });
        })
    };

    //중지 버튼
    if (stopButton) {
        stopButton.addEventListener('click', async () => {
            await stopAttack();
        });
    }

    // 초기 상태 설정
    allReconChecks.forEach(check => check.checked = false);
    
    updateUIState();
});