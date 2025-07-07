# app.py
from flask import Flask, render_template

app = Flask(__name__)

# ==================================================
# 메인 웹 페이지 라우트
# ==================================================
@app.route('/')
def index():
    """
    메인 시뮬레이터 페이지 (base.html)를 렌더링합니다.
    """
    return render_template('main.html')

# ==================================================
# 모듈 HTML 스니펫 제공 라우트
# (각 모듈의 내용을 동적으로 로드하기 위한 빈 껍데기)
# ==================================================
@app.route('/module/<module_name>')
def get_module_html(module_name):
    """
    요청된 모듈의 HTML 스니펫을 반환합니다.
    (실제로는 플레이스홀더 내용만 가집니다)
    """
    # 보안을 위해 허용된 모듈 이름만 렌더링하도록 검증
    # 이 리스트는 base.html의 data-module 속성과 일치해야 합니다.
    allowed_modules = [
        "reconnaissance",
        "analysis",
        "fuzzer",
        "exploits",
        "shellcode",
        "dos",
        "backdoor"
    ]

    if module_name in allowed_modules:
        # 파일명은 언더스코어(_)로 시작하도록 관례적으로 명명
        return render_template(f'_{module_name}_module.html')
    else:
        return "Module not found", 404

# ==================================================
# Flask 애플리케이션 실행
# ==================================================
if __name__ == '__main__':
    # 개발 시 debug=True (코드 변경 시 자동 재시작)
    app.run(debug=True, port=5001)