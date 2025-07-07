// static/js/main.js

// === Global Utility Functions ===
const commonModal = document.getElementById('commonModal');
const modalContentArea = document.getElementById('modalContent');
const closeButton = document.querySelector('.modal .close-button');

// Function to open the common modal with given data
window.openCommonModalWithData = function(data) {
    modalContentArea.textContent = JSON.stringify(data, null, 2);
    commonModal.style.display = "block";
}

// Function to close the common modal
window.closeCommonModal = function() {
    commonModal.style.display = "none";
}

// Attach event listeners for the common modal close button and outside click
if (closeButton) {
    closeButton.onclick = window.closeCommonModal;
}
window.onclick = function(event) {
    if (event.target == commonModal) {
        window.closeCommonModal();
    }
}

// === Sidebar Navigation ===
function openNav() {
    document.getElementById("mySidebar").style.width = "250px";
    document.getElementById("main-content").style.marginLeft = "250px";
}

function closeNav() {
    document.getElementById("mySidebar").style.width = "0";
    document.getElementById("main-content").style.marginLeft = "0";
}

// === Module Management ===
const moduleDisplayArea = document.getElementById('module-display-area');

// Object to store initializer functions for each module's JavaScript.
// Each module's JS will export a function that this loader calls.
const moduleInitializers = {};

// Register initializer for Reconnaissance module
// (This would typically be in reconnaissance.js, but for now,
// we'll put it directly here for demonstration.
// In a larger project, you'd dynamically load module-specific JS files.)
moduleInitializers['reconnaissance'] = function() {
    console.log("Reconnaissance module JavaScript initialized.");

    const targetUrlInput = document.getElementById('targetUrl');
    const startButton = document.getElementById('startButton');
    const stopButton = document.getElementById('stopButton');
    const logArea = document.getElementById('logArea');

    let eventSource = null; // SSE connection for this module

    // Function to start the SSE stream for Reconnaissance
    function startReconStream() {
        if (eventSource) {
            eventSource.close(); // Close existing connection if any
            eventSource = null;
        }
        eventSource = new EventSource('/stream/reconnaissance');

        eventSource.onmessage = function(event) {
            const logData = JSON.parse(event.data);
            console.log('Received log:', logData);

            // Special handling for scan completion message
            if (logData.status === 'scan_complete') {
                logArea.innerHTML += `<p class="log-entry scan_complete"><strong>${logData.message}</strong></p>`;
                // No need to disable buttons here, as it's handled by stop button click
                return;
            }

            const logEntryDiv = document.createElement('div');
            logEntryDiv.classList.add('log-entry');
            logEntryDiv.classList.add(logData.status || 'default');

            let messageHtml = `<strong>[${logData.log_id || 'N/A'}] ${logData.timestamp ? logData.timestamp.split('T')[1].split('.')[0] : 'N/A'}</strong> `;

            if (logData.attack_type) {
                 messageHtml += `<span><strong>Type:</strong> ${logData.attack_type}</span>`;
            }
            if (logData.full_url) {
                messageHtml += `<span><strong>URL:</strong> <a href="${logData.full_url}" target="_blank">${logData.full_url}</a></span>`;
            }
            if (logData.http_response_code) {
                messageHtml += `<span><strong>Status:</strong> ${logData.http_response_code}</span>`;
            }
            if (logData.message) {
                 messageHtml += `<span><strong>Message:</strong> ${logData.message}</span>`;
            }
            if (logData.form_info) {
                messageHtml += `<span><strong>Form Action:</strong> ${logData.form_info.action_url} (${logData.form_info.method})</span>`;
                messageHtml += `<span><strong>Input Fields:</strong> ${logData.form_info.input_fields.map(f => f.name).join(', ')}</span>`;
            }
            if (logData.http_response_headers) {
                messageHtml += `<span><strong>Server:</strong> ${logData.http_response_headers['Server'] || 'N/A'} <strong>PoweredBy:</strong> ${logData.http_response_headers['X-Powered-By'] || 'N/A'}</span>`;
            }

            logEntryDiv.innerHTML = messageHtml;
            logEntryDiv.onclick = () => window.openCommonModalWithData(logData);

            logArea.prepend(logEntryDiv);
            if (logArea.children.length > 500) { // Limit log entries
                logArea.removeChild(logArea.lastChild);
            }
        };

        eventSource.onerror = function(err) {
            console.error('EventSource failed:', err);
            if (eventSource) {
                eventSource.close();
                eventSource = null;
            }
            logArea.innerHTML += '<p style="color: red;">정찰 스트림 연결 오류 발생 또는 서버 중지됨.</p>';
            startButton.disabled = false;
            stopButton.disabled = true;
        };
    }

    // Attach event listeners to buttons
    startButton.onclick = async () => {
        const targetUrl = targetUrlInput.value;
        if (!targetUrl) {
            alert('대상 URL을 입력해주세요.');
            return;
        }

        logArea.innerHTML = '<p>정찰 시작 중...</p>';
        startButton.disabled = true;
        stopButton.disabled = false;

        try {
            const response = await fetch('/api/reconnaissance/start', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ target_url: targetUrl })
            });
            const data = await response.json();
            if (response.ok) {
                console.log(data.message);
                logArea.innerHTML = `<p>${data.message}</p>`;
                startReconStream(); // Start SSE after successful start API call
            } else {
                alert(`오류: ${data.message}`);
                startButton.disabled = false;
                stopButton.disabled = true;
            }
        } catch (error) {
            console.error('정찰 시작 요청 실패:', error);
            alert('정찰 시작 중 네트워크 오류가 발생했습니다.');
            startButton.disabled = false;
            stopButton.disabled = true;
        }
    };

    stopButton.onclick = async () => {
        logArea.innerHTML = '<p>정찰 중지 중...</p>';
        startButton.disabled = false;
        stopButton.disabled = true;

        if (eventSource) {
            eventSource.close(); // Close SSE connection immediately
            eventSource = null;
            console.log('SSE connection closed.');
        }

        try {
            const response = await fetch('/api/reconnaissance/stop', { method: 'POST' });
            const data = await response.json();
            if (response.ok) {
                console.log(data.message);
                logArea.innerHTML += `<p>${data.message}</p>`;
            } else {
                alert(`오류: ${data.message}`);
            }
        } catch (error) {
            console.error('정찰 중지 요청 실패:', error);
            alert('정찰 중지 중 네트워크 오류가 발생했습니다.');
        }
    };
};

// Global function to load module content and initialize its JS
window.loadModule = async function(moduleName) {
    // Before loading a new module, attempt to stop any ongoing SSE streams
    // This requires tracking active SSE streams, which is complex for now.
    // For simplicity, we'll rely on the module's own stop logic when switching,
    // or assume SSE will naturally terminate if its backend thread stops.
    // A more robust solution would involve a global SSE management.

    closeNav(); // Close sidebar after selection

    try {
        moduleDisplayArea.innerHTML = '로딩 중...'; // Show loading indicator

        // Fetch the module's HTML snippet
        const response = await fetch(`/module/${moduleName}`);
        if (!response.ok) {
            throw new Error(`Failed to load module: ${moduleName}`);
        }
        const htmlContent = await response.text();

        // Inject HTML into the display area
        moduleDisplayArea.innerHTML = htmlContent;

        // Initialize module-specific JavaScript if an initializer exists
        if (moduleInitializers[moduleName]) {
            moduleInitializers[moduleName]();
        } else {
            console.warn(`No initializer found for module: ${moduleName}`);
            // Display a message if no JS is associated
            moduleDisplayArea.innerHTML += `<p>JavaScript for ${moduleName} module not found or not initialized.</p>`;
        }

        // Update active class in sidebar
        document.querySelectorAll('.sidebar a').forEach(link => {
            link.classList.remove('active');
        });
        const activeLink = document.querySelector(`.sidebar a[data-module="${moduleName}"]`);
        if (activeLink) {
            activeLink.classList.add('active');
        }

    } catch (error) {
        console.error('Error loading module:', error);
        moduleDisplayArea.innerHTML = `<p style="color: red;">모듈 로드 실패: ${error.message}</p>`;
    }
};

// === Initial Load ===
document.addEventListener('DOMContentLoaded', () => {
    // Load the default module (Reconnaissance) when the page first loads
    window.loadModule('reconnaissance');

    // Attach click listeners to sidebar navigation links
    document.querySelectorAll('.sidebar a[data-module]').forEach(link => {
        link.addEventListener('click', (event) => {
            event.preventDefault(); // Prevent default link behavior
            const moduleName = event.target.dataset.module;
            window.loadModule(moduleName);
        });
    });
});