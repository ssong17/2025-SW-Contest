# Simulator/__init__.py

from flask import Flask
import logging
import os

def create_app():
    """
    Flask 애플리케이션 인스턴스를 생성하고 초기 설정을 수행합니다.
    이 함수는 Flask 앱의 루트 패키지인 Simulator/__init__.py에 위치합니다.
    """
    # Flask 앱 인스턴스를 생성합니다.
    # __name__은 현재 패키지(Simulator)를 가리키며, Flask는 이 경로를 기준으로
    # 'templates'와 'static' 폴더를 자동으로 찾습니다.
    app = Flask(__name__)
    
    # 보안을 위한 비밀 키 설정. 실제 배포 시에는 환경 변수 등으로 관리하는 것이 좋습니다.
    app.config['SECRET_KEY'] = os.environ.get('FLASK_SECRET_KEY', 'your_super_secret_key_that_is_very_long_and_random')

    # 로깅 설정: 애플리케이션 전반의 로그를 관리합니다.
    # 로그 디렉토리는 Simulator 루트에 생성됩니다.
    log_dir = 'Simulator_Logs'
    if not os.path.exists(log_dir):
        os.makedirs(log_dir)

    logging.basicConfig(
        level=logging.INFO, # 기본 로깅 레벨을 INFO로 설정
        format='[%(asctime)s] %(levelname)s in %(name)s: %(message)s',
        handlers=[
            logging.StreamHandler(), # 콘솔 출력
            logging.FileHandler(os.path.join(log_dir, 'simulator.log')) # 파일 출력
        ]
    )
    
    # 각 모듈 로거의 레벨도 설정합니다.
    logging.getLogger('Reconnaissance').setLevel(logging.INFO)
    logging.getLogger('Analysis').setLevel(logging.INFO)
    logging.getLogger('DoS').setLevel(logging.INFO)
    logging.getLogger('Exploits').setLevel(logging.INFO)
    logging.getLogger('Generic').setLevel(logging.INFO)

    # routes.py에서 정의된 블루프린트를 애플리케이션에 등록합니다.
    # .routes는 현재 패키지(Simulator) 내의 routes.py 파일을 의미합니다.
    from .routes import main_bp
    app.register_blueprint(main_bp)

    app.logger.info("Flask 애플리케이션 초기화 완료 (Simulator/__init__.py에서).")
    return app # 설정된 Flask 앱 인스턴스를 반환