// static/js/main.js

// === Sidebar Navigation Functions ===
function openNav() {
    document.getElementById("mySidebar").style.width = "250px";
    document.getElementById("main-content").style.marginLeft = "250px";
}

function closeNav() {
    document.getElementById("mySidebar").style.width = "0";
    document.getElementById("main-content").style.marginLeft = "0";
}

// === Module Loading Function ===
const moduleDisplayArea = document.getElementById('module-display-area');

// Global function to load module content
window.loadModule = async function(moduleName) {
    closeNav(); // Close sidebar after selection

    try {
        moduleDisplayArea.innerHTML = '로딩 중...'; // Show loading indicator

        // Fetch the module's HTML snippet from the Flask backend
        const response = await fetch(`/module/${moduleName}`);
        if (!response.ok) {
            throw new Error(`Failed to load module: ${moduleName}`);
        }
        const htmlContent = await response.text();

        // Inject HTML into the display area
        moduleDisplayArea.innerHTML = htmlContent;

        // Update active class in sidebar (visual feedback)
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

// === Initial Page Load & Event Listeners ===
document.addEventListener('DOMContentLoaded', () => {
    // Load the default module (Reconnaissance) when the page first loads
    window.loadModule('reconnaissance');

    // Attach click listeners to sidebar navigation links
    document.querySelectorAll('.sidebar a[data-module]').forEach(link => {
        link.addEventListener('click', (event) => {
            event.preventDefault(); // Prevent default link behavior (page reload)
            const moduleName = event.target.dataset.module; // Get module name from data-module attribute
            window.loadModule(moduleName); // Call the module loading function
        });
    });
});