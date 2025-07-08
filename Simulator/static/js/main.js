// static/js/main.js

console.log("----- main.js 파일 로드 및 실행 시작 -----");

// 사이드바 열기/닫기 함수 (기존 코드)
function openNav() {
    document.getElementById("mySidebar").style.width = "250px";
    document.getElementById("main-content").style.marginLeft = "250px";
}

function closeNav() {
    document.getElementById("mySidebar").style.width = "0";
    document.getElementById("main-content").style.marginLeft = "0";
}

// 모듈 로드 로직
document.addEventListener('DOMContentLoaded', () => {
    const moduleDisplayArea = document.getElementById('module-display-area');
    const sidebarLinks = document.querySelectorAll('.sidebar a[data-module]');

    // 초기 로드 시 'Reconnaissance' 모듈을 기본으로 로드
    // 이 부분은 필요에 따라 조정 가능
    loadModule('reconnaissance');


    sidebarLinks.forEach(link => {
        link.addEventListener('click', async (event) => {
            event.preventDefault(); // 기본 링크 동작 방지

            // 현재 활성화된 링크의 'active' 클래스 제거
            sidebarLinks.forEach(l => l.classList.remove('active'));
            // 클릭된 링크에 'active' 클래스 추가
            event.target.classList.add('active');

            const moduleName = event.target.dataset.module;
            await loadModule(moduleName);
        });
    });

    async function loadModule(moduleName) {
        try {
            // Flask 라우트 /module/<module_name> 호출하여 HTML 가져오기
            const response = await fetch(`/module/${moduleName}`);
            if (!response.ok) {
                throw new Error(`HTTP error! status: ${response.status}`);
            }
            const html = await response.text();

            // 기존 내용을 비우고 새로운 HTML 삽입
            moduleDisplayArea.innerHTML = html;

            // --- 여기가 핵심입니다: 동적으로 로드된 스크립트 실행 ---
            // 삽입된 HTML에서 모든 <script> 태그를 찾습니다.
            const scripts = moduleDisplayArea.querySelectorAll('script');
            scripts.forEach(oldScript => {
                const newScript = document.createElement('script');

                // 원본 스크립트의 모든 속성 (src, type 등)을 새 스크립트에 복사
                Array.from(oldScript.attributes).forEach(attr => {
                    newScript.setAttribute(attr.name, attr.value);
                });

                // 스크립트 내용이 있다면 복사 (인라인 스크립트의 경우)
                if (oldScript.textContent) {
                    newScript.textContent = oldScript.textContent;
                }

                // 기존 스크립트 태그를 DOM에서 제거 (중복 실행 방지)
                oldScript.parentNode.removeChild(oldScript);

                // 새 스크립트 태그를 DOM에 추가하여 브라우저가 실행하도록 강제
                // moduleDisplayArea에 추가하거나, body에 추가할 수 있습니다.
                // 현재는 moduleDisplayArea에 추가해도 잘 작동할 것입니다.
                moduleDisplayArea.appendChild(newScript);
            });

            console.log(`모듈 '${moduleName}' 로드 및 스크립트 실행 완료.`);

        } catch (error) {
            console.error(`모듈 '${moduleName}' 로드 실패:`, error);
            moduleDisplayArea.innerHTML = `<p style="color: red;">모듈 '${moduleName}'을(를) 로드하는 데 실패했습니다: ${error.message}</p>`;
        }
    }
});

// 전체 상태 표시기 업데이트 함수 (필요하다면 다른 모듈에서도 호출 가능)
function updateOverallStatus(statusText, statusType = 'idle') {
    const overallStatus = document.getElementById('overall-status');
    if (overallStatus) {
        overallStatus.textContent = `Status: ${statusText}`;
        overallStatus.className = 'status-indicator'; // 기존 클래스 제거
        if (statusType === 'running') {
            overallStatus.classList.add('status-running'); // 예: 주황색
        } else if (statusType === 'success') {
            overallStatus.classList.add('status-success'); // 예: 초록색
        } else if (statusType === 'error') {
            overallStatus.classList.add('status-error'); // 예: 빨간색
        } else { // idle
            overallStatus.classList.add('status-idle'); // 예: 회색
        }
    }
}

// 초기 상태 설정
updateOverallStatus('IDLE', 'idle');

// CSS에 status-running, status-success, status-error, status-idle 클래스에 대한 스타일 추가 필요
