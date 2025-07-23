# Simulator/app.py
from Simulator import create_app

app = create_app() # Flask 애플리케이션 인스턴스 생성

if __name__ == '__main__':
    # 포트 5001로 실행
    app.run(debug=True, host='0.0.0.0', port=5001)