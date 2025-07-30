# Simulator/routes/web_routes.py

import os
import logging
from flask import Blueprint, render_template, current_app

web_bp = Blueprint('web_bp', 
                   __name__, 
                   template_folder='../templates')
logger = logging.getLogger(__name__) 

#허용 된 모듈 목록
ALLOWED_MODULES = [
    "reconnaissance",
    "analysis",
    "exploits",
    "dos",
    "generic"
]

@web_bp.route('/')
def main(): #애플리케이션 메인 페이지 렌더링
    logger.info("루트 경로 요청에 대해 'main.html'을 제공합니다")
    return render_template('main.html')

@web_bp.route('/modules/<module_name>')
def get_module_html(module_name): #모듈 별 HTML template 렌더링 라우트
    if module_name in ALLOWED_MODULES:
        filename = f"{module_name}.html"
        
        if os.path.exists(os.path.join(current_app.root_path, 'templates', filename)):
            logger.info(f"Module Template: '{filename}' for module {module_name}")
            
            return render_template(filename)

        else:
            logger.warning(f"허용되지 않거나 존재하지 않는 모듈 입니다: {module_name}")
            return "Module Not Found", 404