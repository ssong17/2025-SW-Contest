// Simulator/static/js/reconnaissance.js

import {
    getAttackParams,
    updateStatus,
    setUIState,
    startAttack,
    stopAttack
} from './utils.js'

// DOM 요소들을 가져옵니다.
const startButton = document.getElementById('startButton');
const stopButton = document.getElementById('stopButton');
const reconHttpCheckbox = document.getElementById('reconHttp');
const reconPortScanCheckbox = document.getElementById('reconPortScan');
const reconOsFingerprintingCheckbox = document.getElementById('reconOsFingerprinting');
const portScanOptions = document.getElementById('portScanOptions');
const scanTypeSelect = document.getElementById('scanType');
const customPortRange = document.getElementById('customPortRange');
const startPortInput = document.getElementById('startPort');
const endPortInput = document.getElementById('endPort');
const timeoutInput = document.getElementById('timeout');
const concurrencyInput = document.getElementById('concurrency');
