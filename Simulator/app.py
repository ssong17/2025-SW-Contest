# app.py
from flask import Flask
import logging
from routes import main_bp # routes.py에서 정의할 블루프린트 임포트

def create_app():
    app = Flask(__name__)

    # 로깅 설정
    logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(name)s - %(levelname)s - %(message)s')

    # 블루프린트 등록
    # routes.py에 정의된 main_bp 블루프린트를 앱에 등록합니다.
    app.register_blueprint(main_bp)

    return app

if __name__ == '__main__':
    # create_app 함수를 호출하여 앱 인스턴스를 생성
    app = create_app()
    # Flask 실행
    app.run(debug=True, port=5001)