#Utils/attack_manager.py 

import threading
import queue
import time
import json

from Simulator.utils.logging_manager import setup_logging, shared_queue

logger = setup_logging('TaskManager') #전역로거 설정

_attack_thread = None #현재 공격을 실행 중인 객체
_attack_stop = None #현재 공격 thread에 중지 신호를 보낼 객체
_attack_name = None #현재 실행중인 공격 이름
_attack_type = None #현재 실행중인 공격 타입
_attack_id = None
_attack_log_queue = shared_queue 

#thread 내에서 실제 공격 작접 수행
def _run_attack_thread(function, name, type, id, stop, log_queue, **args):
    global _attack_name, _attack_type, _attack_id

    _attack_name = name
    _attack_type = type
    _attack_id = id
    
    type = type if type else ""
    
    logger.info(f"{name}({type}) 공격 시작 [ID: {id}]")
    logger.info(f"'{name}({id})' thread 시작 지시됨. 인자: {args}")
    
    log_queue.put({
        'event': 'attack_start',
        'data': {
            'attack_name': name,
            'attack_type': type,
            'attack_id': id,
            'args': args
        }
    })

    try: #실제 공격 함수 실행
        results = function(stop, log_queue, **args)
    
        final_data = { #공격 성공 메시지 추가
            'attack_name': name,
            'attack_type': type,
            'attack_id': id,
            'status': 'completed' if not stop.is_set() else 'stopped',
            'results': results,
            'args_used': args
        }
        log_queue.put({
            'event': 'attack_complete', 
            'data': final_data
        })
        
        if stop.is_set():
            logger.info(f"{name}({type}) 공격 중지 [ID: {id}]")
        else:
            logger.info(f"{name}({type}) 공격 완료 [ID: {id}]")
        
    except Exception as e:
        logger.error(f"공격 중 오류 발생 ({name}/{type} 공격: {e}", exc_info=True)
        log_queue.put({'event': 'attack_error', 
                       'data': {
                           'attack_name': name,
                           'attack_type': type,
                           'attack_id': id,
                           'message': str(e)}})
    finally:
        logger.info(f"{name}({type}) 공격 thread 처리 완료 [ID: {id}]")

        if _attack_id == id: #전역 변수 초기화
            _reset_attack_state()

def _reset_attack_state():
    global _attack_thread, _attack_stop, _attack_name, _attack_type, _attack_id
    
    _attack_thread = None
    _attack_stop = None
    _attack_name = None
    _attack_type = None
    _attack_id = None
    
    logger.debug("공격 변수가 초기화 되었습니다.")
    
def is_attack_running(): #실행 중인 공격 확인
    return _attack_thread is not None and _attack_thread.is_alive()

def get_attack_status(): #공격 작업 상태 반환
    return {
        "is_running": is_attack_running(),
        "attack_name": _attack_name,
        "attack_type": _attack_type,
        "attack_id": _attack_id
    }

def init_attack(function, name, id, type=None, **args): #공격 스레스 생성 및 실행
    global _attack_thread, _attack_stop

    if is_attack_running():
        message = f"{_attack_name}({_attack_id})이 이미 실행 중입니다. {name}({id})을 시작할 수 없습니다."
        logger.warning(message)
        return False, message

    _attack_stop = threading.Event() #중지 이벤트 객체 생성
    
    while not _attack_log_queue.empty(): #큐 비우기
        try:
            _attack_log_queue.get_nowait()
            _attack_log_queue.task_done()
        except queue.Empty:
            break

    #공격 thread 생성 및 실행
    _attack_thread = threading.Thread(
        target=_run_attack_thread,
        args=(function, name, type, id, _attack_stop, _attack_log_queue),
        kwargs=args,
        name=f"{type}_thread_{id}",
        daemon=True
    )
    _attack_thread.start() #attack thread 실행
    
    logger.info(f"'{name}({id})' thread 시작 지시됨. 인자: {args}")
    return True, f"'{name}({id})'가 성공적으로 시작되었습니다." #성공 메시지 반환

def stop_attack(): #공격 작업 중지
    global _attack_thread, _attack_stop, _attack_name, _attack_type, _attack_id

    if not is_attack_running(): #현재 실행 중인 공격 확인
        message = "현재 실행 중인 공격이 없습니다."
        logger.info(message)
        
        return False, message
    
    name = _attack_name
    type = _attack_type
    id = _attack_id
    
    logger.info(f"{name} 공격 중지 요청. type: {type} (ID: {id})")
    
    if _attack_stop: #중지 신호 전송
        _attack_stop.set()
        _attack_log_queue.put({
            'event': 'attack_status',
            'data': {
                'attack_name': name,
                'attack_type': _attack_type,
                'attack_id': _attack_id,
                'status': 'stopping',
                'message': '공격 중지 요청됨'
            }
        })
    
    _attack_thread.join(timeout=5) #5초 후 thread 종료

    if _attack_thread.is_alive(): #thread 종료 확인
        message = f"{_attack_name}({_attack_id})가 정해진 시간내에 종료되지 않았습니다. 추가 조치가 필요합니다."
        logger.warning(message) # 경고 로그 기록
        
        return False, message
    else:
        message = f"{_attack_name}({_attack_id})가 성공적으로 중지되었습니다."
        logger.info(message)
        _reset_attack_state()
        
        return True, message

def get_sse_generator():
    while True: #지속적으로 SSE 이벤트 생성
        try:
            log_entry = _attack_log_queue.get(timeout=1) #attack_log_queue에서 메시지 가져옴
            
            event_type = log_entry.get('event', 'log') #이벤트 타입 추출
            event_data = log_entry.get('data', log_entry) #이벤트 데이터 추출
            
            yield f"event: {event_type}\ndata: {json.dumps(event_data)}\n\n"
            _attack_log_queue.task_done()
        except queue.Empty:
            pass
        except Exception as e:
            logger.error(f"SSE 스트림 중 오류: {e}", exc_info=True)
            yield f"event: error\ndata: {json.dumps({'message': str(e), 'source': 'SSE Generator Error'})}\n\n"
            break
