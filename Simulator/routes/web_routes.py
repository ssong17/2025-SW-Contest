import os
import logging
from flask import Blueprint, render_template, current_app

# 웹 관련 라우트 관리 (template folder를 설정하여 템플릿 파일 경로 지정)
web_bp = Blueprint('web_bp', 
                   __name__, 
                   template_folder='../templates')

logger = logging.getLogger(__name__) 

# 허용된 모듈 목록 정의
ALLOWED_MODULES = [
    "reconnaissance",
    "analysis",
    "exploit",
    "dos",
    "generic",
    "manual"
]

# 루트 경로 (/) 요청 처리 (main.html 템플릿 랜더링)
@web_bp.route('/')
def main():
    logger.debug("루트 경로 요청에 대해 'main.html'을 제공합니다.")
    return render_template('main.html')

# 동적으로 모듈 HTML 요청 시 사용 (<module_name>에 전달 된 모듈 기반으로 html 파일 찾음)
@web_bp.route('/modules/<module_name>')
def get_module_html(module_name):
    # 요청한 모듈이 허용된 모듈 안에 있는지 확인
    if module_name in ALLOWED_MODULES:
        filename = f"{module_name}.html"
        # 파일 존재 여부 확인
        if os.path.exists(os.path.join(current_app.root_path, 'templates', filename)):
            logger.debug(f"Module Template: '{filename}' for module {module_name}")
            return render_template(filename)
        else:
            # 파일이 존재하지 않는 경우
            logger.debug(f"요청된 모듈의 HTML 파일이 존재하지 않습니다: {module_name}.html")
            return "Module Not Found", 404
    else:
        # 허용되지 않는 모듈 이름이 요청된 경우
        logger.debug(f"허용되지 않은 모듈입니다: {module_name}")
        return "Not Allowed Module", 403